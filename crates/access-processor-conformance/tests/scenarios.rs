//! Runs the scripted scenario matrix through every binding and asserts that
//! the embedded, stdio, and UDS exercisers produce identical caller-visible
//! outcomes for every action.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use access_processor_conformance::{
    Action, Content, EffectOptions, Matcher, OutputSpec, Rule, Scenario, SyntheticMessageSpec,
};
use access_processor_protocol::{
    AbortReason, Connection, CoverageStatus, Finalize, FramingProfile, Hello, Invocation,
    ShutdownMode, StreamDisposition,
};
use access_processor_sdk::CallerSession;
#[cfg(unix)]
use access_processor_sdk::ObserveDisposition;
use serde_json::Value;
use tokio::time::Instant;

use common::{
    Binding, Exerciser, active_hello_for, base_scenario, expect_value, filler_for, fresh_hello,
    observe_hello_json, unique, vector, within,
};

fn prefix_rule(prefix: &str, action: Action) -> Rule {
    Rule {
        matcher: Matcher {
            operation_id_prefix: Some(prefix.to_owned()),
            ..Matcher::default()
        },
        action,
    }
}

fn options(delay_ms: u64, durable_ms: Option<u64>, prepared: Option<bool>) -> EffectOptions {
    EffectOptions {
        delay_ms,
        durable_ms,
        prepared,
        coverage: Some(CoverageStatus::Complete),
        reason_code: Some("clean".to_owned()),
    }
}

#[allow(clippy::too_many_lines)]
fn matrix_scenario() -> Scenario {
    let mut scenario = base_scenario();
    let text = |value: &str| Content::Text(value.to_owned());
    scenario.rules = vec![
        prefix_rule("cont", Action::Continue(options(0, None, None))),
        prefix_rule("delay", Action::Continue(options(50, None, None))),
        prefix_rule(
            "repl",
            Action::Replace {
                content: text("replaced-content"),
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "outs",
            Action::Outputs {
                outputs: vec![OutputSpec {
                    slot: "origin_bearer".to_owned(),
                    value: text("bearer-value"),
                }],
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "both",
            Action::ReplaceAndOutputs {
                content: text("replaced-and-output"),
                outputs: vec![OutputSpec {
                    slot: "origin_bearer".to_owned(),
                    value: text("bearer-value"),
                }],
                options: options(0, None, None),
            },
        ),
        prefix_rule("deny", Action::Deny(options(0, None, None))),
        prefix_rule("term", Action::AllowTerminal(options(0, None, None))),
        prefix_rule(
            "synhttp",
            Action::SynthesizeHttpResponse {
                status: 403,
                headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
                body: Some(text("denied")),
                connection: Connection::Close,
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "synmsg",
            Action::SynthesizeServerMessages {
                profile: FramingProfile::Connect,
                messages: vec![
                    SyntheticMessageSpec {
                        content: text("first"),
                        message_type: None,
                    },
                    SyntheticMessageSpec {
                        content: text("second"),
                        message_type: None,
                    },
                ],
                after: StreamDisposition::Close,
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "wsrepl",
            Action::Replace {
                content: text("hello"),
                options: options(0, None, None),
            },
        ),
        prefix_rule("respcont", Action::Continue(options(0, None, None))),
        prefix_rule(
            "resprepl",
            Action::Replace {
                content: text("redacted response"),
                options: options(0, None, None),
            },
        ),
        prefix_rule("respdeny", Action::Deny(options(0, None, None))),
        prefix_rule(
            "respsynth",
            Action::SynthesizeHttpResponse {
                status: 403,
                headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
                body: Some(text("response denied")),
                connection: Connection::Close,
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "serverwstext",
            Action::Replace {
                content: text("redacted text"),
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "serverwsbinary",
            Action::Replace {
                content: Content::Hex("00ff01fe".to_owned()),
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "serverconnect",
            Action::Replace {
                content: text("connect replacement"),
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "servergrpc",
            Action::Replace {
                content: text("grpc replacement"),
                options: options(0, None, None),
            },
        ),
        prefix_rule(
            "serversse",
            Action::Replace {
                content: text("event replacement"),
                options: options(0, None, None),
            },
        ),
        prefix_rule("preptrue", Action::Continue(options(0, None, Some(true)))),
        prefix_rule("prepfalse", Action::Continue(options(0, None, Some(false)))),
        prefix_rule(
            "durable",
            Action::Continue(options(0, Some(100), Some(true))),
        ),
        prefix_rule(
            "fail",
            Action::Fail {
                code: "store_unavailable".to_owned(),
                retryable: true,
                delay_ms: 0,
            },
        ),
        prefix_rule("overload", Action::Overload),
        prefix_rule("never", Action::NeverRespond),
        prefix_rule("late", Action::LateResult { hold_ms: 300 }),
        prefix_rule("malframe", Action::MalformedFrame),
        prefix_rule("malresult", Action::MalformedResult),
        prefix_rule("stale", Action::StaleRevision),
        prefix_rule("elevate", Action::Elevate),
        prefix_rule("disc", Action::Disconnect),
        prefix_rule(
            "obsproc",
            Action::Processed {
                reason_code: Some("accounted".to_owned()),
                delay_ms: 0,
            },
        ),
        prefix_rule(
            "obsdelay",
            Action::Processed {
                reason_code: None,
                delay_ms: 50,
            },
        ),
        prefix_rule(
            "obsretry",
            Action::RejectedRetryable {
                code: "store_unavailable".to_owned(),
                retry_after_ms: Some(250),
                delay_ms: 0,
            },
        ),
        prefix_rule(
            "obsperm",
            Action::RejectedPermanent {
                code: "malformed_content".to_owned(),
                delay_ms: 0,
            },
        ),
        prefix_rule("obsdisc", Action::Disconnect),
        prefix_rule("obsmal", Action::MalformedResult),
    ];
    scenario
}

fn invocation(base: &str, prefix: &str, budget_ms: u64) -> Invocation {
    let mut value = vector("invoke", base)["metadata"].clone();
    value["operation_id"] = Value::from(format!("{prefix}_{}", unique("op")));
    value["event_id"] = Value::from(unique("ev"));
    value["remaining_budget_ms"] = Value::from(budget_ms);
    expect_value(&value)
}

fn stream_invocation(prefix: &str) -> Invocation {
    let mut value =
        vector("result", "effects-synthesize-server-messages")["context"]["invocation"].clone();
    value["operation_id"] = Value::from(format!("{prefix}_{}", unique("op")));
    value["event_id"] = Value::from(unique("ev"));
    expect_value(&value)
}

#[cfg(unix)]
fn observation(base: &str, prefix: &str, attempt: &str, sequence: u64) -> Invocation {
    let mut value = vector("invoke", base)["metadata"].clone();
    value["operation_id"] = Value::from(format!("{prefix}_{}", unique("op")));
    value["event_id"] = Value::from(unique("ev"));
    value["source_attempt_id"] = Value::from(attempt);
    value["sequence"] = Value::from(sequence);
    expect_value(&value)
}

const HTTP: &str = "active-http-request-unit";
const HTTP_SYNTH: &str = "active-http-request-unit-synthesize";
const HTTP_POLICY: &str = "active-http-request-unit-policy";
const HTTP_FINAL: &str = "active-http-request-unit-finalization";
const WS_TEXT: &str = "active-stream-message-client-websocket-text";
const HTTP_RESPONSE: &str = "active-http-response-unit";
const SERVER_WS_TEXT: &str = "active-stream-message-server-websocket-text";
const SERVER_WS_BINARY: &str = "active-stream-message-server-websocket-binary";
const SERVER_CONNECT: &str = "active-stream-message-server";
const SERVER_GRPC: &str = "active-stream-message-server-grpc";
const SERVER_SSE: &str = "active-stream-message-server-sse";
const BUDGET: u64 = 5_000;

/// Active cases: (name, invocation base, rule prefix, budget).
fn active_cases() -> Vec<(&'static str, Invocation)> {
    vec![
        ("continue", invocation(HTTP, "cont", BUDGET)),
        ("delay", invocation(HTTP, "delay", BUDGET)),
        ("replace", invocation(HTTP, "repl", BUDGET)),
        ("outputs", invocation(HTTP_POLICY, "outs", BUDGET)),
        (
            "replace_and_outputs",
            invocation(HTTP_POLICY, "both", BUDGET),
        ),
        ("deny", invocation(HTTP, "deny", BUDGET)),
        ("allow_terminal", invocation(HTTP_POLICY, "term", BUDGET)),
        ("synthesize_http", invocation(HTTP_SYNTH, "synhttp", BUDGET)),
        ("synthesize_messages", stream_invocation("synmsg")),
        (
            "websocket_text_replace",
            invocation(WS_TEXT, "wsrepl", BUDGET),
        ),
        (
            "http_response_continue",
            invocation(HTTP_RESPONSE, "respcont", BUDGET),
        ),
        (
            "http_response_replace",
            invocation(HTTP_RESPONSE, "resprepl", BUDGET),
        ),
        (
            "http_response_deny",
            invocation(HTTP_RESPONSE, "respdeny", BUDGET),
        ),
        (
            "http_response_synthesize",
            invocation(HTTP_RESPONSE, "respsynth", BUDGET),
        ),
        (
            "server_websocket_text_replace",
            invocation(SERVER_WS_TEXT, "serverwstext", BUDGET),
        ),
        (
            "server_websocket_binary_replace",
            invocation(SERVER_WS_BINARY, "serverwsbinary", BUDGET),
        ),
        (
            "server_connect_replace",
            invocation(SERVER_CONNECT, "serverconnect", BUDGET),
        ),
        (
            "server_grpc_replace",
            invocation(SERVER_GRPC, "servergrpc", BUDGET),
        ),
        (
            "server_sse_replace",
            invocation(SERVER_SSE, "serversse", BUDGET),
        ),
        ("prepared_true", invocation(HTTP_FINAL, "preptrue", BUDGET)),
        (
            "prepared_false",
            invocation(HTTP_FINAL, "prepfalse", BUDGET),
        ),
        ("durable", invocation(HTTP_FINAL, "durable", BUDGET)),
        ("failure", invocation(HTTP, "fail", BUDGET)),
        ("overload", invocation(HTTP, "overload", BUDGET)),
        ("never_respond_deadline", invocation(HTTP, "never", 200)),
        ("late_result", invocation(HTTP, "late", 100)),
        ("malformed_frame", invocation(HTTP, "malframe", BUDGET)),
        ("malformed_result", invocation(HTTP, "malresult", BUDGET)),
        ("stale_revision", invocation(HTTP, "stale", BUDGET)),
        ("elevation", invocation(HTTP, "elevate", BUDGET)),
        ("disconnect", invocation(HTTP, "disc", BUDGET)),
    ]
}

#[cfg(unix)]
fn observe_cases() -> Vec<(&'static str, Invocation)> {
    let head = "observe-http-request-head";
    vec![
        (
            "observe_processed",
            observation(head, "obsproc", "att_p", 0),
        ),
        ("observe_delayed", observation(head, "obsdelay", "att_d", 0)),
        (
            "observe_retryable",
            observation(head, "obsretry", "att_r", 0),
        ),
        (
            "observe_permanent",
            observation(head, "obsperm", "att_q", 0),
        ),
        ("observe_malformed", observation(head, "obsmal", "att_m", 0)),
        (
            "observe_disconnect",
            observation(head, "obsdisc", "att_x", 0),
        ),
    ]
}

async fn active_session(
    exerciser: &mut Exerciser,
    headroom: Duration,
    invocation: &Invocation,
) -> CallerSession {
    let hello: Hello = expect_value(&fresh_hello(active_hello_for(invocation)));
    exerciser
        .connect(hello, |config| config.with_deadline_headroom(headroom))
        .await
        .expect("active session")
}

async fn run_active(
    binding: Binding,
    cases: &[(&'static str, Invocation)],
) -> BTreeMap<String, String> {
    let mut exerciser = Exerciser::start(binding, matrix_scenario()).await;
    let mut outcomes = BTreeMap::new();
    for (name, invocation) in cases.iter().cloned() {
        let headroom = if name == "late_result" {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(2)
        };
        let session = active_session(&mut exerciser, headroom, &invocation).await;
        let started = Instant::now();
        let call = session
            .invoke(&invocation, &filler_for(&invocation))
            .expect("invoke admitted");
        let mut outcome = match within(call.wait()).await {
            Ok(reply) => {
                let mut region = Vec::new();
                for descriptor in reply.result.attachments() {
                    reply
                        .attachments
                        .expose(&descriptor.id, |bytes| region.extend_from_slice(bytes));
                }
                format!(
                    "result {:?} region {:?}",
                    reply.result,
                    String::from_utf8_lossy(&region)
                )
            }
            Err(error) => format!("error {error:?}"),
        };
        let elapsed = started.elapsed();
        match name {
            "delay" => assert!(elapsed >= Duration::from_millis(50), "{binding:?}: delay"),
            "durable" => assert!(
                elapsed >= Duration::from_millis(100),
                "{binding:?}: durable"
            ),
            _ => {}
        }
        if session.outcome().is_none() {
            if name == "late_result" {
                // An unrelated Pong is not blocked by the held result. Once
                // the delay matures, another control exchange drives and
                // observes the late frame.
                within(session.ping(Duration::from_secs(10)))
                    .await
                    .expect("ping");
                tokio::time::sleep(Duration::from_millis(400)).await;
                within(session.ping(Duration::from_secs(10)))
                    .await
                    .expect("ping after held result matures");
                let counters = session.counters();
                let _ = write!(
                    outcome,
                    " late={} deadlines={} cancels={}",
                    counters.late_results, counters.deadlines, counters.cancels_sent
                );
            }
            if matches!(name, "prepared_true" | "prepared_false" | "durable") {
                let commit = Finalize::commit(
                    invocation.operation_id.clone(),
                    "unit_01",
                    2,
                    "8cadf3662fd44afaa5c8d8402b73e167",
                    access_processor_protocol::ForwardingOutcome::PublicationStarted,
                );
                let state = within(session.finalize(&commit, Duration::from_secs(10))).await;
                let again = within(session.finalize(
                    &Finalize::abort(invocation.operation_id.clone(), AbortReason::Cancelled),
                    Duration::from_secs(10),
                ))
                .await;
                let _ = write!(outcome, " finalize {state:?} then {again:?}");
            }
            let ack =
                within(session.shutdown(ShutdownMode::Drain, Duration::from_millis(500), "reload"))
                    .await;
            let _ = write!(outcome, " shutdown {ack:?}");
        } else {
            exerciser.expect_current_stdio_failure();
            let ended = within(session.ended()).await;
            let _ = write!(outcome, " ended {ended:?}");
        }
        outcomes.insert(name.to_owned(), outcome);
    }
    exerciser.stop().await;
    outcomes
}

#[cfg(unix)]
async fn run_observe(
    binding: Binding,
    cases: &[(&'static str, Invocation)],
) -> BTreeMap<String, String> {
    let mut exerciser = Exerciser::start(binding, matrix_scenario()).await;
    let mut outcomes = BTreeMap::new();
    for (name, invocation) in cases.iter().cloned() {
        let hello: Hello = expect_value(&fresh_hello(observe_hello_json()));
        let session = exerciser
            .connect(hello, |config| config)
            .await
            .expect("observe session");
        let started = Instant::now();
        let outcome = match session.observe(&invocation, &filler_for(&invocation)) {
            ObserveDisposition::Admitted(receipt) => {
                let ack = within(receipt.acknowledged()).await;
                if name == "observe_delayed" {
                    assert!(started.elapsed() >= Duration::from_millis(50));
                }
                format!("ack {ack:?} outcome {:?}", session.outcome())
            }
            other => format!("disposition {other:?}"),
        };
        if session.outcome().is_none() {
            within(session.close()).await;
        }
        outcomes.insert(name.to_owned(), outcome);
    }
    exerciser.stop().await;
    outcomes
}

fn assert_equivalent(name: &str, runs: &BTreeMap<Binding, BTreeMap<String, String>>) {
    let reference = runs.get(&Binding::Embedded).expect("embedded run");
    for (binding, outcomes) in runs {
        assert_eq!(
            outcomes.len(),
            reference.len(),
            "{name}: {binding:?} coverage"
        );
        for (case, outcome) in outcomes {
            assert_eq!(
                outcome,
                reference.get(case).expect("case"),
                "{name}: {case} differs between {binding:?} and embedded"
            );
        }
    }
}

#[tokio::test]
async fn active_scenario_matrix_is_equivalent_across_bindings() {
    // The same identifiers go to every binding so outcomes compare exactly.
    let cases = active_cases();
    let mut runs = BTreeMap::new();
    for binding in Binding::ALL {
        runs.insert(binding, run_active(binding, &cases).await);
    }
    assert_equivalent("active", &runs);
    let reference = &runs[&Binding::Embedded];
    let expect = |case: &str, needle: &str| {
        assert!(
            reference[case].contains(needle),
            "{case}: expected {needle:?} in {:?}",
            reference[case]
        );
    };
    expect("continue", "flow: Continue");
    expect("delay", "flow: Continue");
    expect("replace", "replacement: Some(");
    expect("replace", "replaced-content");
    expect("outputs", "slot: \"origin_bearer\"");
    expect("replace_and_outputs", "replaced-and-output");
    expect("deny", "flow: Deny");
    expect("allow_terminal", "flow: AllowTerminal");
    expect("synthesize_http", "HttpResponse(");
    expect("synthesize_messages", "StreamServerMessages(");
    expect("websocket_text_replace", "LogicalMessage");
    expect("http_response_continue", "flow: Continue");
    expect("http_response_replace", "redacted response");
    expect("http_response_deny", "flow: Deny");
    expect("http_response_synthesize", "HttpResponse(");
    expect("server_websocket_text_replace", "redacted text");
    expect("server_websocket_binary_replace", "\\0�\\u{1}�");
    expect("server_connect_replace", "connect replacement");
    expect("server_grpc_replace", "grpc replacement");
    expect("server_sse_replace", "event replacement");
    expect("prepared_true", "prepared: Some(true)");
    expect("prepared_true", "finalize Ok(Committed) then Ok(Conflict)");
    expect("prepared_false", "prepared: Some(false)");
    expect("prepared_false", "finalize Ok(Committed)");
    expect("durable", "finalize Ok(Committed)");
    expect("failure", "code: \"store_unavailable\", retryable: true");
    expect("overload", "code: \"receiver_overloaded\", retryable: true");
    expect("never_respond_deadline", "code: \"deadline\"");
    expect("late_result", "error Deadline");
    expect("late_result", "late=1 deadlines=1 cancels=1");
    expect("malformed_frame", "ended Session(");
    expect("malformed_result", "error Protocol(MissingField)");
    expect("stale_revision", "error Protocol(StaleRevision)");
    expect("elevation", "error Protocol(CapabilityElevation)");
    expect("disconnect", "error Closed(Disconnected)");
}

#[cfg(unix)]
#[tokio::test]
async fn observe_scenario_matrix_is_equivalent_across_bindings() {
    let cases = observe_cases();
    let mut runs = BTreeMap::new();
    for binding in [Binding::Embedded, Binding::Uds] {
        runs.insert(binding, run_observe(binding, &cases).await);
    }
    assert_equivalent("observe", &runs);
    let reference = &runs[&Binding::Embedded];
    assert!(
        reference["observe_processed"].contains("Processed { reason_code: Some(\"accounted\")")
    );
    assert!(reference["observe_retryable"].contains("RejectedRetryable"));
    assert!(reference["observe_permanent"].contains("RejectedPermanent"));
    assert!(reference["observe_malformed"].contains("Lost"));
    assert!(reference["observe_disconnect"].contains("Lost"));
    assert!(reference["observe_disconnect"].contains("Disconnected"));
}

#[tokio::test]
async fn stdio_admits_only_one_active_class() {
    let mut exerciser = Exerciser::start(Binding::Stdio, base_scenario()).await;
    let hello: Hello = expect_value(&fresh_hello(observe_hello_json()));
    let error = exerciser.connect(hello, |config| config).await.err();
    assert_eq!(
        error,
        Some(access_processor_sdk::SdkError::PeerProtocolError(
            access_processor_protocol::ProtocolErrorCode::Other
        ))
    );
    exerciser.stop().await;
}
