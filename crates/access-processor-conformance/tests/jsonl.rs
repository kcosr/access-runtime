//! JSON-lines projection corpus and independent reference checks.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use access_processor_protocol::jsonl::{self, Error, Request};
use access_processor_protocol::{
    Event, Hello, HelloAck, Invocation, Message, NegotiatedSession, Payload, ProtocolLimits,
    ResultMessage, SensitiveAttachments, ValidatedInvocation, decode, negotiate,
    validate_invocation, validate_result, validate_result_attachment_region,
};
use serde_json::Value;
use zeroize::Zeroizing;

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/access-processor-jsonl")
}

fn corpus() -> Value {
    serde_json::from_slice(&fs::read(fixture_root().join("corpus.json")).expect("read corpus"))
        .expect("parse corpus")
}

fn assert_closed_objects(value: &Value, path: &str) {
    match value {
        Value::Object(object) => {
            if (object.get("type") == Some(&Value::from("object"))
                || object.contains_key("properties"))
                && object.get("additionalProperties") != Some(&Value::Bool(false))
            {
                panic!("open schema object at {path}");
            }
            for (name, child) in object {
                assert_closed_objects(child, &format!("{path}/{name}"));
            }
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                assert_closed_objects(child, &format!("{path}/{index}"));
            }
        }
        _ => {}
    }
}

fn line(case: &Value) -> Vec<u8> {
    case.get("line").map_or_else(
        || serde_json::to_vec(&case["record"]).expect("serialize record"),
        materialize,
    )
}

fn materialize(value: &Value) -> Vec<u8> {
    if let Some(text) = value.as_str() {
        return text.as_bytes().to_vec();
    }
    let prefix = value.get("prefix").and_then(Value::as_str).unwrap_or("");
    let repeated = value["repeat"].as_str().expect("repeat");
    let count = usize::try_from(value["count"].as_u64().expect("count")).expect("usize count");
    let suffix = value.get("suffix").and_then(Value::as_str).unwrap_or("");
    let mut bytes = Vec::with_capacity(prefix.len() + repeated.len() * count + suffix.len());
    bytes.extend_from_slice(prefix.as_bytes());
    for _ in 0..count {
        bytes.extend_from_slice(repeated.as_bytes());
    }
    bytes.extend_from_slice(suffix.as_bytes());
    bytes
}

fn common_pending(request: &Request) -> (Invocation, NegotiatedSession) {
    let vector_name = match request.event {
        Event::AccessRequestContext => "active-access-request-context.json",
        Event::HttpRequestUnit => "active-http-request-unit.json",
        event => panic!("unsupported JSON-lines event {event:?}"),
    };
    let path = fixture_root()
        .parent()
        .expect("fixtures")
        .join("access-processor-protocol/vectors/invoke")
        .join(vector_name);
    let vector: Value = serde_json::from_slice(&fs::read(path).expect("common vector"))
        .expect("common vector JSON");
    let mut invocation: Invocation = decode(
        &serde_json::to_vec(&vector["metadata"]).expect("metadata"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("common invocation");
    if request.event == Event::HttpRequestUnit {
        "http-policy".clone_into(&mut invocation.binding_id);
    }
    invocation.operation_id.clone_from(&request.operation_id);
    invocation.event = request.event;
    invocation.stage = request.stage;
    invocation.rule_id.clone_from(&request.rule_id);
    invocation.identity.clone_from(&request.identity);
    invocation
        .execution_context
        .clone_from(&request.execution_context);
    invocation.remaining_budget_ms = Some(request.remaining_budget_ms);
    invocation
        .current_revision
        .clone_from(&request.current_revision);
    invocation.allowed = Some(request.allowed.to_common());
    invocation.validate().expect("adapted common invocation");

    let hello: Hello = decode(
        &serde_json::to_vec(&vector["context"]["hello"]).expect("hello"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("hello");
    let ack: HelloAck = decode(
        &serde_json::to_vec(&vector["context"]["hello_ack"]).expect("hello ack"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("hello ack");
    let session = negotiate(&hello, &ack).expect("session");
    (invocation, session)
}

fn classify_result(
    result: jsonl::ResultRecord,
    pending_case: &Value,
    limits: jsonl::Limits,
) -> &'static str {
    let request = jsonl::decode_request(&line(pending_case), limits).expect("pending request");
    let (pending, session) = common_pending(&request);
    let expanded = match result.expand(&pending, limits) {
        Ok(expanded) => expanded,
        Err(Error::Application(_)) => return "application_invalid",
        Err(error) => {
            assert!(error.terminates_worker());
            return "codec_invalid";
        }
    };
    let protocol_limits = ProtocolLimits::from_session(session.limits);
    let binding = session
        .binding(&pending.binding_id)
        .expect("negotiated source binding");
    let validated_pending = ValidatedInvocation {
        invocation: &pending,
        binding,
        accepted_scope: None,
    };
    let Ok(validated_result) =
        validate_result(&expanded.result, validated_pending, protocol_limits)
    else {
        return "application_invalid";
    };
    let attachments_valid = expanded.expose_attachments(|bytes| {
        validate_result_attachment_region(&validated_result, validated_pending, bytes).is_ok()
    });
    if attachments_valid {
        "valid"
    } else {
        "application_invalid"
    }
}

#[test]
fn rust_codec_matches_the_language_neutral_corpus() {
    let corpus = corpus();
    let default_limits: jsonl::Limits =
        serde_json::from_value(corpus["limits"].clone()).expect("limits");
    default_limits.validate().expect("valid limits");
    for case in corpus["cases"].as_array().expect("cases") {
        let limits: jsonl::Limits = case.get("limits").map_or(default_limits, |value| {
            serde_json::from_value(value.clone()).expect("case limits")
        });
        limits.validate().expect("valid case limits");
        let expected = case["expected"].as_str().expect("expected");
        if case["kind"] == "framing" {
            let maximum = case
                .get("maximum")
                .and_then(Value::as_u64)
                .unwrap_or(limits.max_request_line_bytes);
            let mut decoder =
                jsonl::LineDecoder::new(usize::try_from(maximum).expect("usize framing maximum"))
                    .expect("decoder");
            let wire = materialize(&case["wire"]);
            let outcome = decoder.push(&wire).and_then(|_| decoder.finish());
            assert_eq!(
                outcome.is_ok(),
                expected == "valid",
                "{}",
                case["name"].as_str().expect("name")
            );
            continue;
        }
        let bytes = line(case);
        let observed = match case["kind"].as_str().expect("kind") {
            "hello" => jsonl::decode_hello(&bytes).map(|_| "valid"),
            "ready" => jsonl::decode_ready(&bytes).map(|_| "valid"),
            "request" => jsonl::decode_request(&bytes, limits).map(|_| "valid"),
            "result" => jsonl::decode_result(&bytes, limits).map(|result| {
                case.get("pending").map_or("valid", |pending_name| {
                    let pending_name = pending_name.as_str().expect("pending name");
                    let pending_case = corpus["cases"]
                        .as_array()
                        .expect("cases")
                        .iter()
                        .find(|candidate| candidate["name"] == pending_name)
                        .expect("pending case");
                    classify_result(result, pending_case, limits)
                })
            }),
            other => panic!("unknown case kind {other}"),
        }
        .unwrap_or("codec_invalid");
        assert_eq!(
            observed,
            expected,
            "{}",
            case["name"].as_str().expect("name")
        );
    }
}

#[test]
fn published_schemas_are_draft_2020_12_and_closed() {
    for name in ["hello", "ready", "request", "result"] {
        let schema: Value = serde_json::from_slice(
            &fs::read(fixture_root().join(format!("schemas/{name}.schema.json"))).expect("schema"),
        )
        .expect("schema JSON");
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_closed_objects(&schema, name);
    }
}

#[test]
fn projection_omits_topology_and_inlines_common_content() {
    let common_root = fixture_root()
        .parent()
        .expect("fixtures")
        .join("access-processor-protocol");
    let vector: Value = serde_json::from_slice(
        &fs::read(common_root.join("vectors/invoke/active-http-request-unit.json"))
            .expect("common vector"),
    )
    .expect("common JSON");
    let mut metadata = vector["metadata"].clone();
    let text = b"{\n  \"message\": \"hello\"\n}";
    metadata["attachments"][0]["length"] = Value::from(text.len() as u64);
    metadata["allowed"]["replacement"]["max_bytes"] = Value::from(1_048_576_u64);
    let invocation: Invocation = decode(
        &serde_json::to_vec(&metadata).expect("metadata"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("common invocation");
    let attachments =
        SensitiveAttachments::split(&invocation.attachments, Zeroizing::new(text.to_vec()))
            .expect("attachments");
    let limits = jsonl::Limits::new(32_768, 1_048_576, 1_048_576).expect("limits");
    let projected = jsonl::project_request(&invocation, &attachments, limits).expect("project");
    let encoded = jsonl::encode_request(&projected, limits).expect("encode");
    let value: Value = serde_json::from_slice(&encoded).expect("projected JSON");
    for omitted in [
        "binding_id",
        "operation",
        "event_id",
        "chain_execution_id",
        "exchange_id",
        "step_id",
        "origin",
        "policy_generation",
        "source",
        "destination",
        "provenance",
        "attachments",
    ] {
        assert!(value.get(omitted).is_none(), "{omitted} was not omitted");
    }
    assert_eq!(
        value["payload"]["content"]["text"].as_str(),
        std::str::from_utf8(text).ok()
    );
    assert!(value["payload"]["content"].get("attachment").is_none());
    assert_eq!(
        jsonl::decode_request(&encoded, limits)
            .expect("round trip")
            .operation_id(),
        invocation.operation_id
    );
}

#[test]
fn projection_limit_excess_is_nonfatal_ineligible() {
    let common_root = fixture_root()
        .parent()
        .expect("fixtures")
        .join("access-processor-protocol");
    let vector: Value = serde_json::from_slice(
        &fs::read(common_root.join("vectors/invoke/active-http-request-unit.json"))
            .expect("common vector"),
    )
    .expect("common JSON");
    let mut metadata = vector["metadata"].clone();
    let text = b"12345";
    metadata["attachments"][0]["length"] = Value::from(text.len() as u64);
    metadata["allowed"]["replacement"]["max_bytes"] = Value::from(1_048_576_u64);
    let invocation: Invocation = decode(
        &serde_json::to_vec(&metadata).expect("metadata"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("common invocation");
    let attachments =
        SensitiveAttachments::split(&invocation.attachments, Zeroizing::new(text.to_vec()))
            .expect("attachments");

    let body_limited = jsonl::Limits::new(32_768, 4, 1_048_576).expect("body-limited profile");
    let body_error = jsonl::project_request(&invocation, &attachments, body_limited)
        .expect_err("inline body exceeds profile");
    assert_eq!(body_error, Error::IneligibleInvocation);
    assert!(!body_error.terminates_worker());

    let mut metadata_invocation = invocation.clone();
    let Payload::HttpRequest(payload) = &mut metadata_invocation.payload else {
        panic!("HTTP request payload")
    };
    payload.headers = (0..access_processor_protocol::bounds::MAX_LIST_LEN)
        .map(|index| (format!("x-metadata-{index}"), "x".repeat(32)))
        .collect();
    let metadata_limited =
        jsonl::Limits::new(1, 1_048_576, 1_048_576).expect("metadata-limited profile");
    let metadata_error =
        jsonl::project_request(&metadata_invocation, &attachments, metadata_limited)
            .expect_err("metadata exceeds profile");
    assert_eq!(metadata_error, Error::IneligibleInvocation);
    assert!(!metadata_error.terminates_worker());
}

#[test]
fn inline_replacement_expands_to_the_common_result_shape() {
    let corpus = corpus();
    let limits: jsonl::Limits = serde_json::from_value(corpus["limits"].clone()).expect("limits");
    let request_case = corpus["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == "http-multiline-json-source")
        .expect("request case");
    let result_case = corpus["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == "replace-and-continue")
        .expect("result case");
    let projected_request =
        jsonl::decode_request(&line(request_case), limits).expect("projected request");

    let common_root = fixture_root()
        .parent()
        .expect("fixtures")
        .join("access-processor-protocol");
    let vector: Value = serde_json::from_slice(
        &fs::read(common_root.join("vectors/invoke/active-http-request-unit.json"))
            .expect("common vector"),
    )
    .expect("common JSON");
    let mut metadata = vector["metadata"].clone();
    metadata["operation_id"] = Value::from(projected_request.operation_id().to_owned());
    metadata["current_revision"] = request_case["record"]["current_revision"].clone();
    let pending: Invocation = decode(
        &serde_json::to_vec(&metadata).expect("metadata"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("pending invocation");
    let hello: Hello = decode(
        &serde_json::to_vec(&vector["context"]["hello"]).expect("hello"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("common hello");
    let ack: HelloAck = decode(
        &serde_json::to_vec(&vector["context"]["hello_ack"]).expect("hello ack"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("common hello ack");
    let session = negotiate(&hello, &ack).expect("common session");
    let protocol_limits = ProtocolLimits::from_session(session.limits);
    let validated_pending =
        validate_invocation(&pending, &session, protocol_limits).expect("common invocation grant");
    let projected_result = jsonl::decode_result(&line(result_case), limits).expect("result");
    let expanded = projected_result.expand(&pending, limits).expect("expand");
    expanded
        .result
        .validate()
        .expect("common structural result");
    let validated_result = validate_result(&expanded.result, validated_pending, protocol_limits)
        .expect("common result authority");
    assert_eq!(expanded.result.event_id(), pending.event_id);
    assert_eq!(expanded.result.operation_id(), pending.operation_id);
    let ResultMessage::Effects {
        replacement: Some(replacement),
        attachments,
        ..
    } = &expanded.result
    else {
        panic!("replacement effects")
    };
    assert_eq!(replacement.attachment, "replacement");
    assert_eq!(attachments.len(), 1);
    expanded.expose_attachments(|bytes| {
        assert_eq!(attachments[0].length, bytes.len() as u64);
        assert!(std::str::from_utf8(bytes).is_ok());
        validate_result_attachment_region(&validated_result, validated_pending, bytes)
            .expect("common attachment validation");
    });
}

#[test]
fn wrong_result_operation_is_a_fatal_correlation_class() {
    let limits = jsonl::Limits::new(32_768, 1024, 1024).expect("limits");
    let result = jsonl::decode_result(
        br#"{"type":"result","processing_protocol_version":2,"operation_id":"other","outcome":"effects","flow":"continue","outputs":[]}"#,
        limits,
    )
    .expect("result");
    let common_root = fixture_root()
        .parent()
        .expect("fixtures")
        .join("access-processor-protocol/vectors/invoke/active-access-request-context.json");
    let vector: Value =
        serde_json::from_slice(&fs::read(common_root).expect("vector")).expect("JSON");
    let pending: Invocation = decode(
        &serde_json::to_vec(&vector["metadata"]).expect("metadata"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("pending");
    assert!(matches!(
        result.expand(&pending, limits),
        Err(Error::WrongOperationId)
    ));
}

#[test]
fn result_effect_violations_are_application_errors_or_common_grant_failures() {
    let limits = jsonl::Limits::new(32_768, 1024, 1024).expect("limits");
    let common_root = fixture_root()
        .parent()
        .expect("fixtures")
        .join("access-processor-protocol/vectors/invoke/active-access-request-context.json");
    let vector: Value =
        serde_json::from_slice(&fs::read(common_root).expect("vector")).expect("JSON");
    let pending: Invocation = decode(
        &serde_json::to_vec(&vector["metadata"]).expect("metadata"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("pending");

    for line in [
        format!(
            r#"{{"type":"result","processing_protocol_version":2,"operation_id":"{}","outcome":"effects","flow":"deny","replacement":{{"target":"content","representation":"canonical_identity","text":"blocked"}},"outputs":[]}}"#,
            pending.operation_id
        ),
        format!(
            r#"{{"type":"result","processing_protocol_version":2,"operation_id":"{}","outcome":"effects","flow":"synthesize","outputs":[]}}"#,
            pending.operation_id
        ),
    ] {
        let decoded = jsonl::decode_result(line.as_bytes(), limits).expect("wire-valid result");
        assert!(matches!(
            decoded.expand(&pending, limits),
            Err(Error::Application(
                access_processor_protocol::ProtocolError::InvalidResult
            ))
        ));
    }

    let replacement_line = format!(
        r#"{{"type":"result","processing_protocol_version":2,"operation_id":"{}","outcome":"effects","flow":"continue","replacement":{{"target":"content","representation":"canonical_identity","text":"x"}},"outputs":[]}}"#,
        pending.operation_id
    );
    let replacement =
        jsonl::decode_result(replacement_line.as_bytes(), limits).expect("wire-valid replacement");
    let expanded = replacement
        .expand(&pending, limits)
        .expect("structurally valid common result");
    let hello: Hello = decode(
        &serde_json::to_vec(&vector["context"]["hello"]).expect("hello"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("hello");
    let ack: HelloAck = decode(
        &serde_json::to_vec(&vector["context"]["hello_ack"]).expect("hello ack"),
        access_processor_protocol::bounds::MAX_METADATA_BYTES,
    )
    .expect("hello ack");
    let session = negotiate(&hello, &ack).expect("session");
    let protocol_limits = ProtocolLimits::from_session(session.limits);
    let validated = validate_invocation(&pending, &session, protocol_limits).expect("invocation");
    assert!(validate_result(&expanded.result, validated, protocol_limits).is_err());
}

#[test]
fn stdlib_python_reference_accepts_the_same_corpus_and_schemas() {
    let status = Command::new("python3")
        .arg(fixture_root().join("reference_exerciser.py"))
        .arg("--self-test-schema")
        .status()
        .expect("run Python schema support self-test");
    assert!(status.success());

    let status = Command::new("python3")
        .arg(fixture_root().join("reference_exerciser.py"))
        .arg("--check-corpus")
        .arg(fixture_root().join("corpus.json"))
        .status()
        .expect("run Python reference");
    assert!(status.success());
}

#[test]
fn stdlib_python_reference_serves_persistent_sequential_stdio() {
    let corpus = corpus();
    let cases = corpus["cases"].as_array().expect("cases");
    let hello = cases
        .iter()
        .find(|case| case["name"] == "hello")
        .expect("hello");
    let first = cases
        .iter()
        .find(|case| case["name"] == "metadata-only-context")
        .expect("first");
    let second = cases
        .iter()
        .find(|case| case["name"] == "http-empty-entity")
        .expect("second");
    let mut child = Command::new("python3")
        .arg(fixture_root().join("reference_exerciser.py"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn reference");
    {
        let input = child.stdin.as_mut().expect("stdin");
        for case in [hello, first, second] {
            input.write_all(&line(case)).expect("write record");
            input.write_all(b"\n").expect("write LF");
        }
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("reference output");
    assert!(output.status.success());
    assert_eq!(output.stderr, [] as [u8; 0]);
    let lines: Vec<&[u8]> = output
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|record| !record.is_empty())
        .collect();
    assert_eq!(lines.len(), 3);
    jsonl::decode_ready(lines[0]).expect("ready");
    let limits: jsonl::Limits = serde_json::from_value(corpus["limits"].clone()).expect("limits");
    assert_eq!(
        jsonl::decode_result(lines[1], limits)
            .expect("first result")
            .operation_id(),
        "op_context"
    );
    assert_eq!(
        jsonl::decode_result(lines[2], limits)
            .expect("second result")
            .operation_id(),
        "op_empty"
    );
}
