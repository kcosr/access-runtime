//! Runs the shared golden corpus through every binding and asserts that the
//! embedded, stdio, and UDS exercisers answer identically.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use access_processor_conformance::{
    Action, FrameSelector, Literal, Matcher, Rule, Scenario, WireEffect, WireFault, WireFrameKind,
};
use access_processor_protocol::{
    Finalize, FinalizeAck, FinalizeAction, FinalizeState, Flow, Hello, Invocation, OperationCounts,
    ProtocolErrorCode, ProtocolErrorMessage, ResultMessage, SessionClass, Shutdown, ShutdownAck,
    ShutdownMode, bounds,
};
use access_processor_sdk::{
    CallerSession, InvokeError, ObservationAck, ObserveDisposition, SdkError, SessionOutcome,
};
use access_rpc_session::{CorrelationId, FrameKind};
use serde_json::Value;

use common::{
    Binding, Exerciser, active_hello_json, base_scenario, corpus_limits, decode_frame,
    expect_value, expected_code, expected_error, fresh_hello, hex_decode, metadata_bytes,
    region_for, unique, vector, vectors, within,
};

type Outcomes = BTreeMap<String, String>;

fn class_of(hello: &Value) -> SessionClass {
    match hello["session"]["class"].as_str() {
        Some("observe") => SessionClass::Observe,
        _ => SessionClass::Active,
    }
}

fn contract_summary(session: &CallerSession) -> String {
    let contract = session.contract();
    let bindings: Vec<&str> = contract
        .bindings
        .iter()
        .map(access_processor_protocol::Binding::id)
        .collect();
    format!(
        "{:?} {:?} {:?} {}",
        contract.limits, bindings, contract.features, contract.receiver_instance_id
    )
}

fn is_valid(doc: &Value) -> bool {
    doc["expected"].as_str() == Some("valid")
}

fn expected_hello_code(doc: &Value) -> ProtocolErrorCode {
    let unsupported_offer = doc["metadata"]["processing_protocol_versions"]
        .as_array()
        .is_some_and(|versions| {
            !versions.is_empty()
                && !versions.iter().any(|version| {
                    version.as_u64()
                        == Some(u64::from(
                            access_processor_protocol::PROCESSING_PROTOCOL_VERSION,
                        ))
                })
        });
    if unsupported_offer {
        ProtocolErrorCode::UnsupportedVersion
    } else {
        ProtocolErrorCode::InvalidHandshake
    }
}

fn applicable_cases(
    binding: Binding,
    cases: impl IntoIterator<Item = (String, SessionClass)>,
) -> BTreeSet<String> {
    cases
        .into_iter()
        .filter_map(|(name, class)| binding.supports(class).then_some(name))
        .collect()
}

fn assert_applicable_cases(
    name: &str,
    binding: Binding,
    outcomes: &Outcomes,
    expected: &BTreeSet<String>,
) {
    let actual: BTreeSet<String> = outcomes.keys().cloned().collect();
    assert_eq!(
        actual, *expected,
        "{name}: {binding:?} did not exercise its exact applicable corpus"
    );
}

/// Asserts every binding produced the same outcome for every shared case.
fn assert_equivalent(name: &str, runs: &BTreeMap<Binding, Outcomes>) {
    let reference = runs.get(&Binding::Embedded).expect("embedded run");
    assert!(!reference.is_empty(), "{name}: empty corpus run");
    for (binding, outcomes) in runs {
        for (case, outcome) in outcomes {
            let expected = reference
                .get(case)
                .unwrap_or_else(|| panic!("{name}: {case} missing from embedded run"));
            assert_eq!(
                outcome, expected,
                "{name}: {case} differs between {binding:?} and embedded"
            );
        }
    }
    #[cfg(unix)]
    {
        let uds = runs.get(&Binding::Uds).expect("uds run");
        assert_eq!(
            uds.keys().collect::<Vec<_>>(),
            reference.keys().collect::<Vec<_>>(),
            "{name}: uds and embedded applicable case sets differ"
        );
    }
}

// ---- hello

#[allow(clippy::too_many_lines)]
async fn run_hello(binding: Binding) -> Outcomes {
    let mut exerciser = Exerciser::start(binding, base_scenario()).await;
    let mut outcomes = Outcomes::new();
    let cases = vectors("hello");
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, doc)| (name.clone(), class_of(&doc["metadata"]))),
    );
    for (name, doc) in cases {
        let metadata = doc["metadata"].clone();
        let class = class_of(&metadata);
        if !binding.supports(class) {
            continue;
        }
        let activated = doc
            .get("context")
            .and_then(|context| context.get("activated"));
        let outcome = if is_valid(&doc) {
            if let Some(activated) = activated {
                let family = unique("fam");
                let mut first = activated["hello"].clone();
                first["session"]["family_id"] = Value::from(family.clone());
                let first: Hello = expect_value(&first);
                let session = exerciser
                    .connect(first, |config| config)
                    .await
                    .expect("activated session");
                let contract = session.contract().clone();
                within(session.close()).await;
                within(session.ended()).await;
                let mut candidate = metadata;
                candidate["session"]["family_id"] = Value::from(family);
                let candidate: Hello = expect_value(&candidate);
                let session = exerciser
                    .connect_retry(candidate, |config| config.with_activated(contract.clone()))
                    .await
                    .unwrap_or_else(|error| panic!("{name}: valid reconnect refused {error:?}"));
                let summary = contract_summary(&session);
                within(session.close()).await;
                format!("reconnected {summary}")
            } else {
                let hello: Hello = expect_value(&fresh_hello(metadata));
                let session = exerciser
                    .connect(hello, |config| config)
                    .await
                    .unwrap_or_else(|error| panic!("{name}: valid hello refused {error:?}"));
                let summary = contract_summary(&session);
                within(session.close()).await;
                format!("activated {summary}")
            }
        } else if let Some(activated) = activated {
            // A reconnect that does not reproduce the activated contract is
            // refused: by the receiver's family registry where one receiver
            // instance serves the family (embedded, UDS), and by the caller's
            // activated-contract check where every stdio session is its own
            // child process.
            let family = unique("fam");
            let mut first = activated["hello"].clone();
            first["session"]["family_id"] = Value::from(family.clone());
            let first: Hello = expect_value(&first);
            let live = exerciser
                .connect(first, |config| config)
                .await
                .expect("activated session");
            let contract = live.contract().clone();
            let mut candidate = metadata.clone();
            candidate["session"]["family_id"] = Value::from(family);
            if binding == Binding::Stdio {
                let candidate: Hello = expect_value(&candidate);
                let error = exerciser
                    .connect(candidate, |config| config.with_activated(contract.clone()))
                    .await
                    .err();
                assert_eq!(
                    error,
                    Some(SdkError::Protocol(
                        access_processor_protocol::ProtocolError::ContractMismatch
                    )),
                    "{name}: caller refuses the narrowed reconnect"
                );
            } else {
                let mut peer = exerciser.raw(class, corpus_limits()).await;
                let reply = peer
                    .hello(serde_json::to_vec(&candidate).expect("serialize"))
                    .await;
                let code = match reply {
                    Some(frame) if frame.header().kind() == FrameKind::ProtocolError => {
                        let report: access_processor_protocol::ProtocolErrorMessage =
                            decode_frame(&frame);
                        Some(report.code)
                    }
                    _ => None,
                };
                assert_eq!(
                    code,
                    Some(ProtocolErrorCode::InvalidHandshake),
                    "{name}: receiver refuses the reconnect"
                );
            }
            within(live.close()).await;
            "reconnect refused".to_owned()
        } else {
            let bytes = match doc.get("metadata_text") {
                Some(text) => text.as_str().expect("text").as_bytes().to_vec(),
                None => serde_json::to_vec(&metadata).expect("serialize"),
            };
            let mut peer = exerciser.raw(class, corpus_limits()).await;
            let reply = peer.hello(bytes).await;
            let code = match reply {
                Some(frame) if frame.header().kind() == FrameKind::ProtocolError => {
                    let report: access_processor_protocol::ProtocolErrorMessage =
                        decode_frame(&frame);
                    Some(report.code)
                }
                _ => None,
            };
            assert_eq!(
                code,
                Some(expected_hello_code(&doc)),
                "{name}: receiver classification"
            );
            format!("rejected {code:?}")
        };
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("hello", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn hello_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_hello(binding).await);
    }
    assert_equivalent("hello", &runs);
}

// ---- hello_ack

fn hello_ack_plan() -> (Scenario, Vec<(String, Value, Value)>) {
    let mut scenario = base_scenario();
    let mut cases = Vec::new();
    for (name, doc) in vectors("hello_ack") {
        let original = context_hello(&doc);
        let original_physical = original["session"]["physical_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let original_family = original["session"]["family_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let key = unique("phys");
        let family = unique("fam");
        let mut hello = original;
        hello["session"]["physical_id"] = Value::from(key.clone());
        hello["session"]["family_id"] = Value::from(family.clone());
        let mut literal = doc["metadata"].clone();
        if literal["physical_session_id"].as_str() == Some(&original_physical) {
            literal["physical_session_id"] = Value::from(key.clone());
        }
        if literal["session_family_id"].as_str() == Some(&original_family) {
            literal["session_family_id"] = Value::from(family);
        }
        scenario.wire_faults.push(WireFault {
            on: FrameSelector {
                kind: WireFrameKind::HelloAck,
                fields: [("physical_session_id".to_owned(), key)]
                    .into_iter()
                    .collect(),
            },
            effect: WireEffect::Replace {
                metadata: Literal::Json(literal.clone()),
                attachments_hex: None,
            },
            once: true,
        });
        cases.push((name, doc, hello));
    }
    (scenario, cases)
}

async fn run_hello_ack(binding: Binding) -> Outcomes {
    let (scenario, cases) = hello_ack_plan();
    let mut exerciser = Exerciser::start(binding, scenario).await;
    let mut outcomes = Outcomes::new();
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _, hello)| (name.clone(), class_of(hello))),
    );
    for (name, doc, hello) in cases {
        if !binding.supports(class_of(&hello)) {
            continue;
        }
        let hello: Hello = expect_value(&hello);
        let outcome = match exerciser
            .connect(hello, |config| config.with_required_bindings(Vec::new()))
            .await
        {
            Ok(session) => {
                assert!(is_valid(&doc), "{name}: invalid acknowledgement accepted");
                let summary = contract_summary(&session);
                within(session.close()).await;
                format!("activated {summary}")
            }
            Err(error) => {
                assert!(
                    !is_valid(&doc),
                    "{name}: valid acknowledgement refused {error:?}"
                );
                assert_eq!(
                    error,
                    SdkError::Protocol(expected_error(&doc)),
                    "{name}: caller classification"
                );
                format!("refused {error:?}")
            }
        };
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("hello_ack", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn hello_ack_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_hello_ack(binding).await);
    }
    assert_equivalent("hello_ack", &runs);
}

// ---- invoke

fn context_hello(doc: &Value) -> Value {
    if let Some(hello) = doc
        .get("context")
        .and_then(|context| context.get("hello"))
        .cloned()
    {
        return hello;
    }
    let mut hello = active_hello_json();
    let metadata = &doc["metadata"];
    let binding_id = metadata["binding_id"].as_str();
    let profile = metadata["payload"]["content"]["payload_profile"].as_str();
    let Some(binding) = hello["bindings"].as_array_mut().and_then(|bindings| {
        bindings
            .iter_mut()
            .find(|binding| binding["id"].as_str() == binding_id)
    }) else {
        return hello;
    };
    if let Some(profile) = profile.filter(|profile| bounds::check_identifier(profile).is_ok()) {
        binding["profile_selection"] = serde_json::json!({"kind":"exact", "profile":profile});
    }
    let mut selected_headers: Vec<&str> = ["headers", "trailers"]
        .into_iter()
        .filter_map(|field| metadata["payload"][field].as_array())
        .flatten()
        .filter_map(|header| header.as_array())
        .filter_map(|header| header.first().and_then(Value::as_str))
        .filter(|name| bounds::is_header_name(name))
        .collect();
    selected_headers.sort_unstable();
    selected_headers.dedup();
    binding["selected_headers"] =
        Value::Array(selected_headers.into_iter().map(Value::from).collect());
    hello
}

async fn run_invoke(binding: Binding) -> Outcomes {
    let mut exerciser = Exerciser::start(binding, base_scenario()).await;
    let mut outcomes = Outcomes::new();
    let cases = vectors("invoke");
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, doc)| (name.clone(), class_of(&context_hello(doc)))),
    );
    for (name, doc) in cases {
        let hello = context_hello(&doc);
        let class = class_of(&hello);
        if !binding.supports(class) {
            continue;
        }
        let outcome = if is_valid(&doc) {
            // Corpus vectors are independent documents, including their
            // sequence keys. Give each one a fresh family/session so a valid
            // vector cannot inherit tracker state from the preceding case.
            let hello: Hello = expect_value(&fresh_hello(hello.clone()));
            let session = exerciser
                .connect(hello, |config| config)
                .await
                .expect("session");
            let invocation: Invocation = expect_value(&doc["metadata"]);
            let region = region_for(&doc, &doc["metadata"]);
            let outcome = if invocation.is_active() {
                let call = session
                    .invoke(&invocation, &region)
                    .expect("invoke admitted");
                let reply = within(call.wait())
                    .await
                    .unwrap_or_else(|error| panic!("{name}: valid invocation failed {error:?}"));
                assert!(
                    matches!(
                        &reply.result,
                        ResultMessage::Effects {
                            flow: Flow::Continue,
                            replacement: None,
                            outputs: None,
                            synthetic: None,
                            attachments,
                            ..
                        } if attachments.is_empty()
                    ),
                    "{name}: permissive exerciser must return an effect-free continue"
                );
                format!("result {:?}", reply.result)
            } else {
                match session.observe(&invocation, &region) {
                    ObserveDisposition::Admitted(receipt) => {
                        let ack = within(receipt.acknowledged()).await;
                        assert_eq!(
                            ack,
                            ObservationAck::Processed { reason_code: None },
                            "{name}: permissive exerciser observation outcome"
                        );
                        format!("ack {ack:?}")
                    }
                    other => panic!("{name}: valid observation was not admitted: {other:?}"),
                }
            };
            within(session.close()).await;
            outcome
        } else {
            let hello_message: Hello = common::decode_value(&fresh_hello(hello))
                .unwrap_or_else(|error| panic!("{name}: invalid invoke context hello: {error:?}"));
            let limits = hello_message.limits;
            let mut peer = exerciser.raw(class, limits).await;
            let ack = peer
                .hello(common::encode_max(&hello_message))
                .await
                .expect("hello acknowledged");
            assert_eq!(ack.header().kind(), FrameKind::HelloAck, "{name}");
            let region = region_for(&doc, &doc["metadata"]);
            peer.write(
                FrameKind::Invoke,
                Some(CorrelationId::new(1).unwrap()),
                metadata_bytes(&doc),
                region,
            )
            .await;
            let code = peer.read_protocol_error().await;
            assert_eq!(
                code,
                Some(expected_code(&doc)),
                "{name}: receiver classification"
            );
            format!("rejected {code:?}")
        };
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("invoke", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn invoke_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_invoke(binding).await);
    }
    assert_equivalent("invoke", &runs);
}

// ---- result

fn result_plan() -> (Scenario, Vec<(String, Value, Value, Value)>) {
    let mut scenario = base_scenario();
    let mut cases = Vec::new();
    let active_default = vector("result", "effects-continue")["context"].clone();
    let observe_default = vector("result", "processed")["context"].clone();
    for (name, doc) in vectors("result") {
        let literal = match doc.get("metadata_text") {
            Some(text) => Literal::Text(text.as_str().expect("text").to_owned()),
            None => Literal::Json(doc["metadata"].clone()),
        };
        scenario.rules.push(Rule {
            matcher: Matcher::rule_id(name.clone()),
            action: Action::LiteralResult {
                metadata: literal,
                attachments_hex: doc
                    .get("attachments_hex")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            },
        });
        let context = match doc.get("context") {
            Some(context) => context.clone(),
            None => match doc["metadata"]["outcome"].as_str() {
                Some("processed" | "rejected_retryable" | "rejected_permanent") => {
                    observe_default.clone()
                }
                _ => active_default.clone(),
            },
        };
        let mut invocation = context["invocation"].clone();
        invocation["rule_id"] = Value::from(name.clone());
        cases.push((name, doc, context["hello"].clone(), invocation));
    }
    (scenario, cases)
}

fn expected_observation_ack(result: &ResultMessage) -> ObservationAck {
    match result {
        ResultMessage::Processed { reason_code, .. } => ObservationAck::Processed {
            reason_code: reason_code.0.clone(),
        },
        ResultMessage::RejectedRetryable { error, .. } => ObservationAck::RejectedRetryable {
            code: error.code.clone(),
            retry_after_ms: error.retry_after_ms,
        },
        ResultMessage::RejectedPermanent { error, .. } => ObservationAck::RejectedPermanent {
            code: error.code.clone(),
        },
        other => panic!("observation fixture has active result {other:?}"),
    }
}

#[allow(clippy::too_many_lines)]
async fn run_result(binding: Binding) -> Outcomes {
    let (scenario, cases) = result_plan();
    let mut exerciser = Exerciser::start(binding, scenario).await;
    let mut outcomes = Outcomes::new();
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _, hello, _)| (name.clone(), class_of(hello))),
    );
    for (name, doc, hello, invocation) in cases {
        let class = class_of(&hello);
        if !binding.supports(class) {
            continue;
        }
        let hello: Hello = expect_value(&fresh_hello(hello));
        let session = exerciser
            .connect(hello, |config| config)
            .await
            .expect("session");
        let invocation: Invocation = expect_value(&invocation);
        let region = common::filler_for(&invocation);
        let outcome = if invocation.is_active() {
            let call = session
                .invoke(&invocation, &region)
                .expect("invoke admitted");
            match within(call.wait()).await {
                Ok(reply) => {
                    assert!(is_valid(&doc), "{name}: invalid result accepted");
                    let literal: ResultMessage = expect_value(&doc["metadata"]);
                    assert_eq!(reply.result, literal, "{name}: result differs from literal");
                    for descriptor in literal.attachments() {
                        assert!(reply.attachments.get(&descriptor.id).is_some());
                    }
                    if let Some(hex) = doc.get("attachments_hex").and_then(Value::as_str) {
                        let mut region = Vec::new();
                        for descriptor in literal.attachments() {
                            reply
                                .attachments
                                .expose(&descriptor.id, |bytes| region.extend_from_slice(bytes));
                        }
                        assert_eq!(region, hex_decode(hex), "{name}: attachment bytes");
                    }
                    format!("accepted {:?}", reply.result)
                }
                Err(error) => {
                    assert!(!is_valid(&doc), "{name}: valid result refused {error:?}");
                    assert_eq!(
                        error,
                        InvokeError::Protocol(expected_error(&doc)),
                        "{name}: caller classification"
                    );
                    let ended = within(session.ended()).await;
                    format!("refused {error:?} ended {ended:?}")
                }
            }
        } else {
            let ObserveDisposition::Admitted(receipt) = session.observe(&invocation, &region)
            else {
                panic!("{name}: observation admitted");
            };
            let ack = within(receipt.acknowledged()).await;
            // A settled acknowledgement orders after any fatal report the
            // driver raised for it, so the outcome is observable here.
            let outcome = session.outcome();
            if is_valid(&doc) {
                let literal: ResultMessage = expect_value(&doc["metadata"]);
                assert_eq!(
                    ack,
                    expected_observation_ack(&literal),
                    "{name}: acknowledgement differs from literal"
                );
                assert!(
                    outcome.is_none(),
                    "{name}: valid acknowledgement ended the session"
                );
            } else {
                assert_eq!(
                    ack,
                    ObservationAck::Lost,
                    "{name}: invalid acknowledgement must not settle successfully"
                );
                assert_eq!(
                    outcome,
                    Some(access_processor_sdk::SessionOutcome::Protocol(
                        expected_error(&doc)
                    )),
                    "{name}: caller classification"
                );
            }
            format!("ack {ack:?} outcome {outcome:?}")
        };
        if session.outcome().is_none() {
            within(session.close()).await;
        }
        if !is_valid(&doc) {
            exerciser.expect_current_stdio_failure();
        }
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("result", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn result_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_result(binding).await);
    }
    assert_equivalent("result", &runs);
}

// ---- finalize

async fn run_finalize(binding: Binding) -> Outcomes {
    let mut exerciser = Exerciser::start(binding, base_scenario()).await;
    let mut outcomes = Outcomes::new();
    let hello: Hello = expect_value(&fresh_hello(active_hello_json()));
    let session = exerciser
        .connect(hello.clone(), |config| config)
        .await
        .expect("session");
    let cases = vectors("finalize");
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _)| (name.clone(), SessionClass::Active)),
    );
    for (name, doc) in cases {
        let outcome = if is_valid(&doc) {
            let mut metadata = doc["metadata"].clone();
            metadata["operation_id"] = Value::from(unique("op"));
            let finalize: Finalize = expect_value(&metadata);
            let expected = match finalize.action() {
                FinalizeAction::Commit => FinalizeState::Committed,
                FinalizeAction::Abort => FinalizeState::Aborted,
            };
            let state = within(session.finalize(&finalize, STEP_BUDGET))
                .await
                .unwrap_or_else(|error| panic!("{name}: valid finalization failed {error:?}"));
            assert_eq!(state, expected, "{name}: permissive finalization state");
            format!("{state:?}")
        } else {
            let mut peer = exerciser.raw(SessionClass::Active, hello.limits).await;
            let fresh: Hello = expect_value(&fresh_hello(active_hello_json()));
            let ack = peer.hello(common::encode_max(&fresh)).await.expect("ack");
            assert_eq!(ack.header().kind(), FrameKind::HelloAck);
            peer.write(
                FrameKind::Finalize,
                Some(CorrelationId::new(1).unwrap()),
                metadata_bytes(&doc),
                Vec::new(),
            )
            .await;
            let code = peer.read_protocol_error().await;
            assert_eq!(
                code,
                Some(expected_code(&doc)),
                "{name}: receiver classification"
            );
            format!("rejected {code:?}")
        };
        outcomes.insert(name, outcome);
    }
    within(session.close()).await;
    assert_applicable_cases("finalize", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

const STEP_BUDGET: Duration = Duration::from_secs(10);

#[tokio::test]
async fn finalize_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_finalize(binding).await);
    }
    assert_equivalent("finalize", &runs);
}

// ---- finalize_ack

fn finalize_ack_plan() -> (Scenario, Vec<(String, Value, Finalize)>) {
    let mut scenario = base_scenario();
    let mut cases = Vec::new();
    for (name, doc) in vectors("finalize_ack") {
        let key = unique("op");
        let mut literal = doc["metadata"].clone();
        let context_finalize = doc
            .get("context")
            .and_then(|context| context.get("finalize"));
        let finalize = if let Some(finalize) = context_finalize {
            let mut finalize = finalize.clone();
            let original = finalize["operation_id"].as_str().unwrap().to_owned();
            finalize["operation_id"] = Value::from(key.clone());
            if literal["operation_id"].as_str() == Some(&original) {
                literal["operation_id"] = Value::from(key.clone());
            }
            expect_value(&finalize)
        } else {
            if literal.get("operation_id").is_some_and(Value::is_string) {
                literal["operation_id"] = Value::from(key.clone());
            }
            Finalize::commit(
                key.clone(),
                "unit_01",
                3,
                "0f34b9a8160c481c8a07919fe75950df",
                access_processor_protocol::ForwardingOutcome::PublicationStarted,
            )
        };
        scenario.wire_faults.push(WireFault {
            on: FrameSelector {
                kind: WireFrameKind::FinalizeAck,
                fields: [("operation_id".to_owned(), key)].into_iter().collect(),
            },
            effect: WireEffect::Replace {
                metadata: Literal::Json(literal),
                attachments_hex: None,
            },
            once: true,
        });
        cases.push((name, doc, finalize));
    }
    (scenario, cases)
}

async fn run_finalize_ack(binding: Binding) -> Outcomes {
    let (scenario, cases) = finalize_ack_plan();
    let mut exerciser = Exerciser::start(binding, scenario).await;
    let mut outcomes = Outcomes::new();
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _, _)| (name.clone(), SessionClass::Active)),
    );
    for (name, doc, finalize) in cases {
        let hello: Hello = expect_value(&fresh_hello(active_hello_json()));
        let session = exerciser
            .connect(hello, |config| config)
            .await
            .expect("session");
        let outcome = match within(session.finalize(&finalize, STEP_BUDGET)).await {
            Ok(state) => {
                assert!(is_valid(&doc), "{name}: invalid acknowledgement accepted");
                let literal: FinalizeAck = expect_value(&doc["metadata"]);
                assert_eq!(state, literal.state, "{name}: finalization state");
                format!("state {state:?}")
            }
            Err(error) => {
                assert!(!is_valid(&doc), "{name}: valid acknowledgement refused");
                assert_eq!(
                    error,
                    access_processor_sdk::FinalizeError::Protocol(expected_error(&doc)),
                    "{name}: caller classification"
                );
                format!("refused {error:?}")
            }
        };
        if session.outcome().is_none() {
            within(session.close()).await;
        }
        if !is_valid(&doc) {
            exerciser.expect_current_stdio_failure();
        }
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("finalize_ack", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn finalize_ack_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_finalize_ack(binding).await);
    }
    assert_equivalent("finalize_ack", &runs);
}

// ---- cancel

fn never_invocation() -> Invocation {
    let mut value = vector("invoke", "active-http-request-unit")["metadata"].clone();
    value["operation_id"] = Value::from(unique("never"));
    value["event_id"] = Value::from(unique("ev"));
    value["remaining_budget_ms"] = Value::from(60_000_u64);
    expect_value(&value)
}

fn cancel_scenario() -> Scenario {
    let mut scenario = base_scenario();
    scenario.rules.push(Rule {
        matcher: Matcher {
            operation_id_prefix: Some("never".to_owned()),
            ..Matcher::default()
        },
        action: Action::NeverRespond,
    });
    scenario
}

async fn run_cancel(binding: Binding) -> Outcomes {
    let mut exerciser = Exerciser::start(binding, cancel_scenario()).await;
    let mut outcomes = Outcomes::new();
    let cases = vectors("cancel");
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _)| (name.clone(), SessionClass::Active)),
    );
    for (name, doc) in cases {
        let outcome = if is_valid(&doc) {
            let invocation_doc = vector("invoke", "active-http-request-unit");
            let hello: Hello = expect_value(&fresh_hello(context_hello(&invocation_doc)));
            let session = exerciser
                .connect(hello, |config| config)
                .await
                .expect("session");
            let cancel: access_processor_protocol::Cancel = expect_value(&doc["metadata"]);
            let invocation = never_invocation();
            let call = session
                .invoke(&invocation, &common::filler_for(&invocation))
                .expect("invoke admitted");
            within(session.cancel(call.correlation(), cancel.reason_code)).await;
            let waited = within(call.wait()).await.err();
            let ping = within(session.ping(STEP_BUDGET)).await;
            let ack = within(session.shutdown(ShutdownMode::Drain, STEP_BUDGET, "reload"))
                .await
                .expect("shutdown");
            assert_eq!(
                waited,
                Some(InvokeError::Cancelled),
                "{name}: cancelled call"
            );
            assert_eq!(ping, Ok(()), "{name}: cancellation is non-fatal");
            assert_eq!(
                ack.operations,
                OperationCounts {
                    completed: 0,
                    cancelled: 1,
                    pending: 0,
                },
                "{name}: operation accounting"
            );
            assert_eq!(
                ack.finalizations,
                OperationCounts {
                    completed: 0,
                    cancelled: 0,
                    pending: 0,
                },
                "{name}: finalization accounting"
            );
            format!("{waited:?} ping={ping:?} {:?}", ack.operations)
        } else {
            let invocation_doc = vector("invoke", "active-http-request-unit");
            let hello: Hello = expect_value(&fresh_hello(context_hello(&invocation_doc)));
            let mut peer = exerciser.raw(SessionClass::Active, hello.limits).await;
            let ack = peer.hello(common::encode_max(&hello)).await.expect("ack");
            assert_eq!(ack.header().kind(), FrameKind::HelloAck);
            let invocation = never_invocation();
            let correlation = CorrelationId::new(1).unwrap();
            peer.write(
                FrameKind::Invoke,
                Some(correlation),
                common::encode_max(&invocation),
                common::filler_for(&invocation),
            )
            .await;
            peer.write(
                FrameKind::Cancel,
                Some(correlation),
                metadata_bytes(&doc),
                Vec::new(),
            )
            .await;
            let code = peer.read_protocol_error().await;
            assert_eq!(
                code,
                Some(expected_code(&doc)),
                "{name}: receiver classification"
            );
            format!("rejected {code:?}")
        };
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("cancel", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn cancel_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_cancel(binding).await);
    }
    assert_equivalent("cancel", &runs);
}

// ---- shutdown and shutdown_ack

async fn run_shutdown(binding: Binding) -> Outcomes {
    let mut exerciser = Exerciser::start(binding, base_scenario()).await;
    let mut outcomes = Outcomes::new();
    let cases = vectors("shutdown");
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _)| (name.clone(), SessionClass::Active)),
    );
    for (name, doc) in cases {
        let hello: Hello = expect_value(&fresh_hello(active_hello_json()));
        let outcome = if is_valid(&doc) {
            let shutdown: Shutdown = expect_value(&doc["metadata"]);
            let session = exerciser
                .connect(hello, |config| config)
                .await
                .expect("session");
            let ack = within(session.shutdown(
                shutdown.mode,
                Duration::from_millis(shutdown.remaining_budget_ms),
                &shutdown.reason,
            ))
            .await
            .unwrap_or_else(|error| panic!("{name}: valid shutdown failed {error:?}"));
            let zero = OperationCounts {
                completed: 0,
                cancelled: 0,
                pending: 0,
            };
            assert_eq!(ack.operations, zero, "{name}: operation accounting");
            assert_eq!(ack.finalizations, zero, "{name}: finalization accounting");
            let ended = within(session.ended()).await;
            assert_eq!(ended, SessionOutcome::Shutdown, "{name}: session outcome");
            format!("{ack:?} {ended:?}")
        } else {
            let mut peer = exerciser.raw(SessionClass::Active, hello.limits).await;
            let ack = peer.hello(common::encode_max(&hello)).await.expect("ack");
            assert_eq!(ack.header().kind(), FrameKind::HelloAck);
            peer.write(FrameKind::Shutdown, None, metadata_bytes(&doc), Vec::new())
                .await;
            let code = peer.read_protocol_error().await;
            assert_eq!(
                code,
                Some(expected_code(&doc)),
                "{name}: receiver classification"
            );
            format!("rejected {code:?}")
        };
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("shutdown", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn shutdown_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_shutdown(binding).await);
    }
    assert_equivalent("shutdown", &runs);
}

async fn run_shutdown_ack(binding: Binding) -> Outcomes {
    let mut outcomes = Outcomes::new();
    let cases = vectors("shutdown_ack");
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _)| (name.clone(), SessionClass::Active)),
    );
    for (name, doc) in cases {
        let mut scenario = base_scenario();
        scenario.wire_faults.push(WireFault {
            on: FrameSelector {
                kind: WireFrameKind::ShutdownAck,
                fields: BTreeMap::new(),
            },
            effect: WireEffect::Replace {
                metadata: Literal::Json(doc["metadata"].clone()),
                attachments_hex: None,
            },
            once: false,
        });
        let mut exerciser = Exerciser::start(binding, scenario).await;
        let hello: Hello = expect_value(&fresh_hello(active_hello_json()));
        let session = exerciser
            .connect(hello, |config| config)
            .await
            .expect("session");
        let outcome =
            match within(session.shutdown(ShutdownMode::Drain, STEP_BUDGET, "reload")).await {
                Ok(ack) => {
                    assert!(is_valid(&doc), "{name}: invalid acknowledgement accepted");
                    let literal: ShutdownAck = expect_value(&doc["metadata"]);
                    assert_eq!(ack, literal, "{name}: acknowledgement differs from literal");
                    format!("ack {ack:?}")
                }
                Err(error) => {
                    assert!(!is_valid(&doc), "{name}: valid acknowledgement refused");
                    let expected = expected_error(&doc);
                    assert!(
                        matches!(
                            error,
                            access_processor_sdk::ShutdownError::Protocol(class)
                                | access_processor_sdk::ShutdownError::Closed(
                                    access_processor_sdk::SessionOutcome::Protocol(class)
                                ) if class == expected
                        ),
                        "{name}: caller classification {error:?}"
                    );
                    format!("refused {error:?}")
                }
            };
        within(session.ended()).await;
        exerciser.stop().await;
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("shutdown_ack", binding, &outcomes, &expected_cases);
    outcomes
}

#[tokio::test]
async fn shutdown_ack_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_shutdown_ack(binding).await);
    }
    assert_equivalent("shutdown_ack", &runs);
}

// ---- protocol_error

fn protocol_error_plan() -> (Scenario, Vec<(String, Value, Hello)>) {
    let mut scenario = base_scenario();
    let mut cases = Vec::new();
    for (name, doc) in vectors("protocol_error") {
        let hello = fresh_hello(active_hello_json());
        let key = hello["session"]["physical_id"].as_str().unwrap().to_owned();
        scenario.wire_faults.push(WireFault {
            on: FrameSelector {
                kind: WireFrameKind::HelloAck,
                fields: [("physical_session_id".to_owned(), key)]
                    .into_iter()
                    .collect(),
            },
            effect: WireEffect::InjectAfter {
                kind: WireFrameKind::ProtocolError,
                metadata: Literal::Json(doc["metadata"].clone()),
            },
            once: true,
        });
        cases.push((name, doc, expect_value(&hello)));
    }
    (scenario, cases)
}

async fn run_protocol_error(binding: Binding) -> Outcomes {
    let (scenario, cases) = protocol_error_plan();
    let mut exerciser = Exerciser::start(binding, scenario).await;
    let mut outcomes = Outcomes::new();
    let expected_cases = applicable_cases(
        binding,
        cases
            .iter()
            .map(|(name, _, _)| (name.clone(), SessionClass::Active)),
    );
    for (name, doc, hello) in cases {
        let expected_terminal = !is_valid(&doc) || doc["metadata"]["fatal"].as_bool() == Some(true);
        let session = exerciser
            .connect(hello, |config| config)
            .await
            .expect("session");
        let outcome = if is_valid(&doc) {
            let literal: ProtocolErrorMessage = expect_value(&doc["metadata"]);
            if literal.fatal {
                let ended = within(session.ended()).await;
                assert_eq!(
                    ended,
                    SessionOutcome::PeerProtocolError(literal.code),
                    "{name}: fatal report ends the session"
                );
                format!("fatal {:?}", literal.code)
            } else {
                let ping = within(session.ping(STEP_BUDGET)).await;
                assert_eq!(ping, Ok(()), "{name}: non-fatal report ended liveness");
                assert!(
                    session.outcome().is_none(),
                    "{name}: non-fatal report ended the session"
                );
                within(session.close()).await;
                "alive".to_owned()
            }
        } else {
            let ended = within(session.ended()).await;
            let expected = expected_error(&doc);
            assert_eq!(
                ended,
                SessionOutcome::Protocol(expected),
                "{name}: caller classification"
            );
            format!("invalid {expected:?}")
        };
        if expected_terminal {
            exerciser.expect_current_stdio_failure();
        }
        outcomes.insert(name, outcome);
    }
    assert_applicable_cases("protocol_error", binding, &outcomes, &expected_cases);
    exerciser.stop().await;
    outcomes
}

#[tokio::test]
async fn protocol_error_corpus_is_equivalent_across_bindings() {
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_protocol_error(binding).await);
    }
    assert_equivalent("protocol_error", &runs);
}

// ---- smoke

#[tokio::test]
async fn every_binding_answers_a_plain_continue() {
    for binding in Binding::ALL {
        let mut exerciser = Exerciser::start(binding, base_scenario()).await;
        let invocation_doc = vector("invoke", "active-http-request-unit");
        let hello: Hello = expect_value(&fresh_hello(context_hello(&invocation_doc)));
        let session = exerciser
            .connect(hello, |config| config)
            .await
            .expect("session");
        let invocation: Invocation = expect_value(&invocation_doc["metadata"]);
        let reply = within(
            session
                .invoke(&invocation, &common::filler_for(&invocation))
                .expect("admitted")
                .wait(),
        )
        .await
        .expect("result");
        assert!(matches!(
            reply.result,
            ResultMessage::Effects {
                flow: access_processor_protocol::Flow::Continue,
                ..
            }
        ));
        let ack = within(session.shutdown(ShutdownMode::Drain, STEP_BUDGET, "reload"))
            .await
            .expect("shutdown");
        assert_eq!(ack.operations.completed, 1);
        exerciser.stop().await;
    }
}
