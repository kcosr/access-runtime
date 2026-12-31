use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use access_rpc_session::{
    CorrelationError, CorrelationId, CorrelationRegistry, FRAME_HEADER_LEN, FrameHeader, FrameKind,
    Lane, ReplyDisposition, RetiredCorrelation, SessionLimits as FrameLimits,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;

const MAX: usize = bounds::MAX_METADATA_BYTES;

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/access-processor-protocol")
}

fn read_json(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap_or_else(|_| panic!("read {}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("parse {}", path.display()))
}

fn vector_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for group in ["vectors", "applicability"] {
        let root = fixture_root().join(group);
        for message in fs::read_dir(&root).expect("vectors directory") {
            let message = message.expect("entry").path();
            for file in fs::read_dir(&message).expect("message directory") {
                let file = file.expect("entry").path();
                if file
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    files.push(file);
                }
            }
        }
    }
    files.sort();
    files
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

fn decode_value<T: Message>(value: &Value) -> Result<T, ProtocolError> {
    decode(&serde_json::to_vec(value).expect("serialize"), MAX)
}

fn session_from(context: &Value) -> Result<NegotiatedSession, ProtocolError> {
    let hello: Hello = decode_value(&context["hello"])?;
    let ack: HelloAck = decode_value(&context["hello_ack"])?;
    negotiate(&hello, &ack)
}

fn run_vector(doc: &Value) -> Result<(), ProtocolError> {
    let message = doc["message"].as_str().expect("message");
    let bytes = match doc.get("metadata_text") {
        Some(text) => text.as_str().expect("text").as_bytes().to_vec(),
        None => serde_json::to_vec(&doc["metadata"]).expect("serialize"),
    };
    let context = doc.get("context");
    let raw = doc
        .get("attachments_hex")
        .map(|hex| Zeroizing::new(hex_decode(hex.as_str().expect("hex"))));
    match message {
        "hello" => {
            let hello: Hello = decode(&bytes, MAX)?;
            if let Some(activated) = context.and_then(|context| context.get("activated")) {
                let activated = session_from(activated)?;
                let ack = HelloAck::accept_all(&hello, activated.receiver_instance_id.clone());
                let candidate = negotiate(&hello, &ack)?;
                validate_reconnect(&activated, &candidate)?;
            }
        }
        "hello_ack" => {
            let ack: HelloAck = decode(&bytes, MAX)?;
            if let Some(context) = context {
                let hello: Hello = decode_value(&context["hello"])?;
                negotiate(&hello, &ack)?;
            }
        }
        "invoke" => {
            let invocation: Invocation = decode(&bytes, MAX)?;
            if let Some(raw) = raw {
                SensitiveAttachments::split(&invocation.attachments, raw)?;
            }
            if let Some(context) = context {
                let session = session_from(context)?;
                let limits = ProtocolLimits::from_session(session.limits);
                validate_invocation(&invocation, &session, limits)?;
            }
        }
        "result" => {
            let result: ResultMessage = decode(&bytes, MAX)?;
            match context {
                Some(context) => {
                    let session = session_from(context)?;
                    let invocation: Invocation = decode_value(&context["invocation"])?;
                    let limits = ProtocolLimits::from_session(session.limits);
                    let pending = validate_invocation(&invocation, &session, limits)?;
                    let validated = validate_result(&result, pending, limits)?;
                    if let Some(raw) = raw {
                        validate_result_attachment_region(&validated, pending, &raw)?;
                    }
                }
                None => {
                    if let Some(raw) = raw {
                        SensitiveAttachments::split(result.attachments(), raw)?;
                    }
                }
            }
        }
        "finalize" => {
            decode::<Finalize>(&bytes, MAX)?;
        }
        "finalize_ack" => {
            let ack: FinalizeAck = decode(&bytes, MAX)?;
            if let Some(context) = context {
                let finalize: Finalize = decode_value(&context["finalize"])?;
                ack.validate_against(&finalize)?;
            }
        }
        "cancel" => {
            decode::<Cancel>(&bytes, MAX)?;
        }
        "shutdown" => {
            decode::<Shutdown>(&bytes, MAX)?;
        }
        "shutdown_ack" => {
            decode::<ShutdownAck>(&bytes, MAX)?;
        }
        "protocol_error" => {
            decode::<ProtocolErrorMessage>(&bytes, MAX)?;
        }
        other => panic!("unknown message {other}"),
    }
    Ok(())
}

#[test]
fn golden_corpus_outcomes_match() {
    let files = vector_files();
    assert!(
        files.len() >= 200,
        "corpus is unexpectedly small: {}",
        files.len()
    );
    let mut failures = Vec::new();
    let mut valid_by_message: BTreeMap<String, usize> = BTreeMap::new();
    let mut invalid_by_message: BTreeMap<String, usize> = BTreeMap::new();
    for file in &files {
        let doc = read_json(file);
        let message = doc["message"].as_str().expect("message").to_owned();
        assert_eq!(
            file.parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str()),
            Some(message.as_str()),
            "{} lives in the wrong directory",
            file.display()
        );
        let outcome = run_vector(&doc);
        let expected = doc["expected"].as_str().expect("expected");
        match (expected, outcome) {
            ("valid", Ok(())) => {
                *valid_by_message.entry(message).or_default() += 1;
            }
            ("invalid", Err(error)) => {
                let expected_error = doc["expected_error"].as_str().expect("expected_error");
                if error.class() == expected_error {
                    *invalid_by_message.entry(message).or_default() += 1;
                } else {
                    failures.push(format!(
                        "{}: expected {expected_error}, got {}",
                        file.display(),
                        error.class()
                    ));
                }
            }
            ("valid", Err(error)) => {
                failures.push(format!("{}: unexpected {}", file.display(), error.class()));
            }
            ("invalid", Ok(())) => {
                failures.push(format!("{}: accepted unexpectedly", file.display()));
            }
            (other, _) => failures.push(format!("{}: unknown expectation {other}", file.display())),
        }
    }
    assert!(
        failures.is_empty(),
        "corpus failures:\n{}",
        failures.join("\n")
    );
    for message in [
        "hello",
        "hello_ack",
        "invoke",
        "result",
        "finalize",
        "finalize_ack",
        "cancel",
        "shutdown",
        "shutdown_ack",
        "protocol_error",
    ] {
        assert!(
            valid_by_message.get(message).copied().unwrap_or(0) >= 1,
            "{message} needs a valid vector"
        );
        assert!(
            invalid_by_message.get(message).copied().unwrap_or(0) >= 1,
            "{message} needs an invalid vector"
        );
    }
}

#[test]
fn golden_corpus_covers_every_variant() {
    let mut payload_kinds = Vec::new();
    let mut invalid_payload_kinds = Vec::new();
    let mut events = Vec::new();
    let mut invalid_events = Vec::new();
    let mut outcomes = Vec::new();
    let mut flows = Vec::new();
    let mut synthetic_kinds = Vec::new();
    for file in vector_files() {
        let doc = read_json(&file);
        if doc["expected"] != "valid" {
            if doc["message"] == "invoke" {
                if let Some(kind) = doc["metadata"]["payload"]["kind"].as_str() {
                    invalid_payload_kinds.push(kind.to_owned());
                }
                if let Some(event) = doc["metadata"]["event"].as_str() {
                    invalid_events.push(event.to_owned());
                }
            }
            continue;
        }
        let metadata = &doc["metadata"];
        match doc["message"].as_str() {
            Some("invoke") => {
                payload_kinds.push(metadata["payload"]["kind"].as_str().unwrap().to_owned());
                events.push(metadata["event"].as_str().unwrap().to_owned());
            }
            Some("result") => {
                outcomes.push(metadata["outcome"].as_str().unwrap().to_owned());
                if let Some(flow) = metadata["flow"].as_str() {
                    flows.push(flow.to_owned());
                }
                if let Some(kind) = metadata["synthetic"]["kind"].as_str() {
                    synthetic_kinds.push(kind.to_owned());
                }
            }
            _ => {}
        }
    }
    for kind in [
        "access_context",
        "http_request",
        "http_response",
        "http_head",
        "http_body_chunk",
        "http_trailers",
        "source_complete",
        "view_complete",
        "logical_message",
        "stream_source_complete",
        "delivery_complete",
    ] {
        assert!(
            payload_kinds.iter().any(|seen| seen == kind),
            "missing payload {kind}"
        );
        assert!(
            invalid_payload_kinds.iter().any(|seen| seen == kind),
            "missing invalid payload {kind}"
        );
    }
    for event in Event::ALL {
        assert!(
            events.iter().any(|seen| seen == event.as_str()),
            "missing event {}",
            event.as_str()
        );
        assert!(
            invalid_events.iter().any(|seen| seen == event.as_str()),
            "missing invalid event {}",
            event.as_str()
        );
    }
    for outcome in [
        "effects",
        "failure",
        "processed",
        "rejected_retryable",
        "rejected_permanent",
    ] {
        assert!(
            outcomes.iter().any(|seen| seen == outcome),
            "missing outcome {outcome}"
        );
    }
    for flow in ["continue", "allow_terminal", "deny", "synthesize"] {
        assert!(flows.iter().any(|seen| seen == flow), "missing flow {flow}");
    }
    for kind in ["http.response", "stream.server_messages"] {
        assert!(
            synthetic_kinds.iter().any(|seen| seen == kind),
            "missing synthetic {kind}"
        );
    }
}

#[test]
fn active_response_corpus_inventory_is_complete() {
    let valid_invocations = [
        "active-http-response-unit",
        "active-stream-message-server-websocket-text",
        "active-stream-message-server-websocket-binary",
        "active-stream-message-server",
        "active-stream-message-server-grpc",
        "active-stream-message-server-sse",
    ];
    for name in valid_invocations {
        let document = read_json(&fixture_root().join(format!("vectors/invoke/{name}.json")));
        assert_eq!(document["expected"], "valid", "{name}");
        assert_eq!(run_vector(&document), Ok(()), "{name}");
    }

    let valid_results = [
        "effects-http-response-continue",
        "effects-http-response-deny",
        "effects-http-response-replacement",
        "effects-http-response-synthesize",
        "effects-server-websocket-text-replacement",
        "effects-server-websocket-binary-replacement",
        "effects-server-connect-replacement",
        "effects-server-grpc-replacement",
        "effects-server-sse-replacement",
    ];
    for name in valid_results {
        let document = read_json(&fixture_root().join(format!("vectors/result/{name}.json")));
        assert_eq!(document["expected"], "valid", "{name}");
        assert_eq!(run_vector(&document), Ok(()), "{name}");
    }

    for name in [
        "invalid-active-http-response-unit-published",
        "invalid-active-stream-message-server-published",
        "invalid-active-stream-message-server-websocket-text-published",
        "invalid-active-stream-message-server-websocket-binary-published",
        "invalid-active-stream-message-server-grpc-published",
        "invalid-active-stream-message-server-sse-published",
    ] {
        let document = read_json(&fixture_root().join(format!("vectors/invoke/{name}.json")));
        assert_eq!(document["expected_error"], "invalid_invocation", "{name}");
        assert_eq!(run_vector(&document), Err(ProtocolError::InvalidInvocation));
    }

    for name in [
        "invalid-server-response-synthesis",
        "invalid-server-response-outputs",
        "invalid-server-response-finalization",
    ] {
        let document = read_json(&fixture_root().join(format!("vectors/invoke/{name}.json")));
        assert_eq!(document["expected_error"], "invalid_binding", "{name}");
        assert_eq!(run_vector(&document), Err(ProtocolError::InvalidBinding));
    }

    for (name, expected) in [
        (
            "invalid-http-response-stale-revision",
            ProtocolError::StaleRevision,
        ),
        (
            "invalid-server-sse-replacement-not-utf8",
            ProtocolError::InvalidText,
        ),
    ] {
        let document = read_json(&fixture_root().join(format!("vectors/result/{name}.json")));
        assert_eq!(run_vector(&document), Err(expected), "{name}");
    }

    let schema = read_json(&fixture_root().join("schemas/invoke.schema.json"));
    assert_eq!(
        schema["$defs"]["httpResponse"]["properties"]["publication_state"]["const"],
        "head_uncommitted"
    );
    let profiles =
        schema["$defs"]["logicalMessage"]["properties"]["framing"]["properties"]["profile"]["$ref"]
            .as_str();
    assert_eq!(profiles, Some("common.schema.json#/$defs/framingProfile"));
}

// ---- minimal JSON Schema (draft 2020-12 subset) validator used to check the
// published schemas against every valid vector. It supports exactly the
// keywords the schemas use.

struct Schemas {
    files: BTreeMap<String, Value>,
}

impl Schemas {
    fn load() -> Self {
        let mut files = BTreeMap::new();
        let root = fixture_root().join("schemas");
        for entry in fs::read_dir(&root).expect("schemas directory") {
            let path = entry.expect("entry").path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                files.insert(name, read_json(&path));
            }
        }
        Self { files }
    }

    fn resolve<'a>(&'a self, current: &'a str, reference: &str) -> (&'a str, &'a Value) {
        let (file, pointer) = match reference.split_once('#') {
            Some((file, pointer)) => (if file.is_empty() { current } else { file }, pointer),
            None => (reference, ""),
        };
        let file_name = self
            .files
            .keys()
            .find(|name| name.as_str() == file)
            .unwrap_or_else(|| panic!("schema {file} referenced from {current} is missing"));
        let mut node = &self.files[file_name];
        for segment in pointer.split('/').filter(|segment| !segment.is_empty()) {
            node = node
                .get(segment)
                .unwrap_or_else(|| panic!("pointer {reference} in {file} is missing {segment}"));
        }
        (file_name.as_str(), node)
    }

    #[allow(clippy::too_many_lines)]
    fn check(
        &self,
        file: &str,
        schema: &Value,
        instance: &Value,
        path: &str,
        errors: &mut Vec<String>,
    ) {
        let Some(object) = schema.as_object() else {
            if schema == &Value::Bool(false) {
                errors.push(format!("{path}: schema false"));
            }
            return;
        };
        for (keyword, value) in object {
            match keyword.as_str() {
                "$ref" => {
                    let (target_file, target) = self.resolve(file, value.as_str().unwrap());
                    self.check(target_file, target, instance, path, errors);
                }
                "type" => {
                    let allowed: Vec<&str> = match value {
                        Value::String(single) => vec![single.as_str()],
                        Value::Array(list) => {
                            list.iter().map(|item| item.as_str().unwrap()).collect()
                        }
                        _ => panic!("bad type keyword at {path}"),
                    };
                    let actual = match instance {
                        Value::Null => "null",
                        Value::Bool(_) => "boolean",
                        Value::Number(number) => {
                            if number.is_u64() || number.is_i64() {
                                "integer"
                            } else {
                                "number"
                            }
                        }
                        Value::String(_) => "string",
                        Value::Array(_) => "array",
                        Value::Object(_) => "object",
                    };
                    let ok = allowed
                        .iter()
                        .any(|kind| *kind == actual || (*kind == "number" && actual == "integer"));
                    if !ok {
                        errors.push(format!("{path}: type {actual} not in {allowed:?}"));
                    }
                }
                "enum" => {
                    if !value.as_array().unwrap().contains(instance) {
                        errors.push(format!("{path}: not in enum"));
                    }
                }
                "const" => {
                    if value != instance {
                        errors.push(format!("{path}: const mismatch"));
                    }
                }
                "properties" => {
                    if let Some(map) = instance.as_object() {
                        for (name, property) in value.as_object().unwrap() {
                            if let Some(field) = map.get(name) {
                                self.check(
                                    file,
                                    property,
                                    field,
                                    &format!("{path}/{name}"),
                                    errors,
                                );
                            }
                        }
                    }
                }
                "required" => {
                    if let Some(map) = instance.as_object() {
                        for name in value.as_array().unwrap() {
                            if !map.contains_key(name.as_str().unwrap()) {
                                errors.push(format!("{path}: missing {name}"));
                            }
                        }
                    }
                }
                "additionalProperties" => {
                    if let Some(map) = instance.as_object() {
                        let declared = object.get("properties").and_then(Value::as_object);
                        for name in map.keys() {
                            let known =
                                declared.is_some_and(|declared| declared.contains_key(name));
                            if !known {
                                if value == &Value::Bool(false) {
                                    errors.push(format!("{path}: additional property {name}"));
                                } else {
                                    self.check(
                                        file,
                                        value,
                                        &map[name],
                                        &format!("{path}/{name}"),
                                        errors,
                                    );
                                }
                            }
                        }
                    }
                }
                "prefixItems" => {
                    if let Some(list) = instance.as_array() {
                        for (index, (item, schema)) in
                            list.iter().zip(value.as_array().unwrap()).enumerate()
                        {
                            self.check(file, schema, item, &format!("{path}/{index}"), errors);
                        }
                    }
                }
                "items" => {
                    if let Some(list) = instance.as_array() {
                        let skip = object
                            .get("prefixItems")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        for (index, item) in list.iter().enumerate().skip(skip) {
                            self.check(file, value, item, &format!("{path}/{index}"), errors);
                        }
                    }
                }
                "minItems" => {
                    if instance
                        .as_array()
                        .is_some_and(|list| (list.len() as u64) < value.as_u64().unwrap())
                    {
                        errors.push(format!("{path}: too few items"));
                    }
                }
                "maxItems" => {
                    if instance
                        .as_array()
                        .is_some_and(|list| list.len() as u64 > value.as_u64().unwrap())
                    {
                        errors.push(format!("{path}: too many items"));
                    }
                }
                "uniqueItems" => {
                    if let Some(list) = instance.as_array() {
                        for (index, item) in list.iter().enumerate() {
                            if list[..index].contains(item) {
                                errors.push(format!("{path}: duplicate item"));
                            }
                        }
                    }
                }
                "minLength" => {
                    if instance
                        .as_str()
                        .is_some_and(|text| (text.len() as u64) < value.as_u64().unwrap())
                    {
                        errors.push(format!("{path}: too short"));
                    }
                }
                "maxLength" => {
                    if instance
                        .as_str()
                        .is_some_and(|text| text.len() as u64 > value.as_u64().unwrap())
                    {
                        errors.push(format!("{path}: too long"));
                    }
                }
                "minimum" => {
                    if instance
                        .as_f64()
                        .is_some_and(|number| number < value.as_f64().unwrap())
                    {
                        errors.push(format!("{path}: below minimum"));
                    }
                }
                "maximum" => {
                    if instance
                        .as_f64()
                        .is_some_and(|number| number > value.as_f64().unwrap())
                    {
                        errors.push(format!("{path}: above maximum"));
                    }
                }
                "pattern" => {
                    if instance
                        .as_str()
                        .is_some_and(|text| !schema_pattern_matches(value.as_str().unwrap(), text))
                    {
                        errors.push(format!("{path}: pattern mismatch"));
                    }
                }
                "oneOf" => {
                    let matching = value
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|branch| {
                            let mut branch_errors = Vec::new();
                            self.check(file, branch, instance, path, &mut branch_errors);
                            branch_errors.is_empty()
                        })
                        .count();
                    if matching != 1 {
                        errors.push(format!("{path}: oneOf matched {matching} branches"));
                    }
                }
                "anyOf" => {
                    let matching = value.as_array().unwrap().iter().any(|branch| {
                        let mut branch_errors = Vec::new();
                        self.check(file, branch, instance, path, &mut branch_errors);
                        branch_errors.is_empty()
                    });
                    if !matching {
                        errors.push(format!("{path}: anyOf matched nothing"));
                    }
                }
                "allOf" => {
                    for branch in value.as_array().unwrap() {
                        self.check(file, branch, instance, path, errors);
                    }
                }
                "if" => {
                    let mut condition_errors = Vec::new();
                    self.check(file, value, instance, path, &mut condition_errors);
                    let selected = if condition_errors.is_empty() {
                        object.get("then")
                    } else {
                        object.get("else")
                    };
                    if let Some(selected) = selected {
                        self.check(file, selected, instance, path, errors);
                    }
                }
                "then" | "else" | "$schema" | "$id" | "$defs" | "title" | "description"
                | "$comment" => {}
                other => panic!("unsupported schema keyword {other} at {path} in {file}"),
            }
        }
    }
}

fn schema_pattern_matches(pattern: &str, text: &str) -> bool {
    match pattern {
        "^[!-~]{1,128}$" => bounds::is_identifier(text),
        "^[a-z][a-z0-9_]{0,63}$" => bounds::is_code(text),
        "^[!#$%&'*+.^_`|~0-9a-z-]{1,256}$" => bounds::is_header_name(text),
        "^[\\t -~]{0,16384}$" => bounds::is_header_value(text),
        "^[!-~]{1,32768}$" => {
            !text.is_empty()
                && text.len() <= bounds::MAX_URL_LEN
                && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        }
        "^[!#$%&'*+.^_`|~0-9a-z-]{1,64}/[!#$%&'*+.^_`|~0-9a-z-]{1,64}$" => {
            bounds::is_media_type(text)
        }
        "^[!#$%&'*+.^_`|~0-9a-z-]{1,64}$" => bounds::is_coding(text),
        "^[0-9a-f]{32}$" => bounds::is_revision_token(text),
        "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$" => bounds::is_method(text),
        "^[0-9A-Za-z.:[\\]-]{1,253}$" => {
            !text.is_empty()
                && text.len() <= bounds::MAX_HOST_LEN
                && text.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
                })
        }
        other => panic!("unsupported schema pattern {other}"),
    }
}

#[test]
fn schemas_accept_every_valid_vector_and_reject_every_shape_violation() {
    let schemas = Schemas::load();
    for message in [
        "hello",
        "hello_ack",
        "invoke",
        "result",
        "finalize",
        "finalize_ack",
        "cancel",
        "shutdown",
        "shutdown_ack",
        "protocol_error",
    ] {
        assert!(
            schemas
                .files
                .contains_key(&format!("{message}.schema.json")),
            "missing schema for {message}"
        );
    }
    for (name, schema) in &schemas.files {
        assert_eq!(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{name}"
        );
        assert_no_open_objects(schema, name);
    }
    let mut failures = Vec::new();
    let mut shape_rejections = 0_usize;
    for file in vector_files() {
        let doc = read_json(&file);
        let Some(metadata) = doc.get("metadata") else {
            continue;
        };
        let message = doc["message"].as_str().unwrap();
        let schema_name = format!("{message}.schema.json");
        let schema = &schemas.files[&schema_name];
        let mut errors = Vec::new();
        schemas.check(&schema_name, schema, metadata, "", &mut errors);
        let expected_error = doc.get("expected_error").and_then(Value::as_str);
        if doc["expected"] == "valid" {
            if !errors.is_empty() {
                failures.push(format!("{}: {}", file.display(), errors.join("; ")));
            }
        } else if matches!(
            expected_error,
            Some(
                "unknown_field"
                    | "missing_field"
                    | "unknown_discriminant"
                    | "invalid_identifier"
                    | "invalid_code"
                    | "invalid_header"
                    | "invalid_value"
            )
        ) {
            if errors.is_empty() {
                failures.push(format!(
                    "{}: schema accepted a shape violation",
                    file.display()
                ));
            } else {
                shape_rejections += 1;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "schema failures:\n{}",
        failures.join("\n")
    );
    assert!(shape_rejections >= 20);
}

fn assert_no_open_objects(schema: &Value, name: &str) {
    assert_no_open_objects_inner(schema, name, false);
}

fn assert_no_open_objects_inner(schema: &Value, name: &str, conditional_fragment: bool) {
    match schema {
        Value::Object(object) => {
            if !conditional_fragment
                && (object.get("type") == Some(&json!("object"))
                    || object.contains_key("properties"))
            {
                assert_eq!(
                    object.get("additionalProperties"),
                    Some(&Value::Bool(false)),
                    "{name}: object schema without additionalProperties false: {}",
                    serde_json::to_string(schema).unwrap()
                );
            }
            for (keyword, value) in object {
                assert_no_open_objects_inner(
                    value,
                    name,
                    conditional_fragment || matches!(keyword.as_str(), "if" | "then" | "else"),
                );
            }
        }
        Value::Array(list) => {
            for value in list {
                assert_no_open_objects_inner(value, name, conditional_fragment);
            }
        }
        _ => {}
    }
}

// ---- framing v2 frame vectors and correlation/sequence cases

fn frame_limits(limits: &Value) -> FrameLimits {
    let field = |name: &str| u32::try_from(limits[name].as_u64().unwrap()).unwrap();
    FrameLimits::new(
        field("metadata_bytes"),
        field("attachment_bytes"),
        field("frame_body_bytes"),
        field("control_metadata_bytes"),
    )
    .unwrap()
}

fn kind_name(kind: FrameKind) -> &'static str {
    match kind {
        FrameKind::Hello => "hello",
        FrameKind::HelloAck => "hello_ack",
        FrameKind::Invoke => "invoke",
        FrameKind::Result => "result",
        FrameKind::Cancel => "cancel",
        FrameKind::Shutdown => "shutdown",
        FrameKind::Ping => "ping",
        FrameKind::Pong => "pong",
        FrameKind::Finalize => "finalize",
        FrameKind::FinalizeAck => "finalize_ack",
        FrameKind::ShutdownAck => "shutdown_ack",
        FrameKind::ProtocolError => "protocol_error",
    }
}

fn decode_message(message: &str, bytes: &[u8]) -> Result<(), ProtocolError> {
    match message {
        "hello" => decode::<Hello>(bytes, MAX).map(drop),
        "hello_ack" => decode::<HelloAck>(bytes, MAX).map(drop),
        "invoke" => decode::<Invocation>(bytes, MAX).map(drop),
        "result" => decode::<ResultMessage>(bytes, MAX).map(drop),
        "finalize" => decode::<Finalize>(bytes, MAX).map(drop),
        "finalize_ack" => decode::<FinalizeAck>(bytes, MAX).map(drop),
        "cancel" => decode::<Cancel>(bytes, MAX).map(drop),
        "shutdown" => decode::<Shutdown>(bytes, MAX).map(drop),
        "shutdown_ack" => decode::<ShutdownAck>(bytes, MAX).map(drop),
        "protocol_error" => decode::<ProtocolErrorMessage>(bytes, MAX).map(drop),
        other => panic!("unknown message {other}"),
    }
}

#[test]
fn frame_vectors_are_byte_exact_framing_v2() {
    let fixture = read_json(&fixture_root().join("frames/vectors.json"));
    assert_eq!(
        fixture["framing_version"],
        access_rpc_session::FRAMING_VERSION
    );
    assert_eq!(fixture["header_len"], FRAME_HEADER_LEN);
    assert_eq!(
        fixture["processing_protocol_version"],
        PROCESSING_PROTOCOL_VERSION
    );
    let limits = frame_limits(&fixture["limits"]);
    let mut kinds_seen = Vec::new();
    for vector in fixture["vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let wire = hex_decode(vector["hex"].as_str().unwrap());
        let lane = match vector["expected_lane"].as_str().unwrap() {
            "authorize" => Lane::Authorize,
            "observe" => Lane::Observe,
            other => panic!("lane {other}"),
        };
        let header: [u8; FRAME_HEADER_LEN] = wire[..FRAME_HEADER_LEN].try_into().unwrap();
        let header = FrameHeader::decode(header, lane, limits)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(kind_name(header.kind()), vector["expected_kind"], "{name}");
        assert_eq!(
            format!(
                "{:016x}",
                header.correlation_id().map_or(0, CorrelationId::get)
            ),
            vector["expected_correlation_hex"],
            "{name}"
        );
        let body = &wire[FRAME_HEADER_LEN..];
        assert_eq!(
            u32::try_from(body.len()).unwrap(),
            header.body_len(),
            "{name}: body length"
        );
        let metadata = &body[..header.metadata_len() as usize];
        let attachments = &body[header.metadata_len() as usize..];
        assert_eq!(
            hex_encode(metadata),
            vector["expected_metadata_hex"],
            "{name}"
        );
        assert_eq!(
            hex_encode(attachments),
            vector["expected_attachments_hex"],
            "{name}"
        );
        let message = vector["message"].as_str().unwrap();
        decode_message(message, metadata).unwrap_or_else(|error| panic!("{name}: {error}"));
        let descriptors = match message {
            "invoke" => decode::<Invocation>(metadata, MAX).unwrap().attachments,
            "result" => decode::<ResultMessage>(metadata, MAX)
                .unwrap()
                .attachments()
                .to_vec(),
            _ => Vec::new(),
        };
        let split = SensitiveAttachments::split(&descriptors, Zeroizing::new(attachments.to_vec()))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(split.len(), descriptors.len(), "{name}");
        assert_eq!(
            header.allows_attachments_for_test(),
            !attachments.is_empty()
                || matches!(header.kind(), FrameKind::Invoke | FrameKind::Result)
        );
        kinds_seen.push(header.kind());
    }
    for kind in [
        FrameKind::Hello,
        FrameKind::Invoke,
        FrameKind::Result,
        FrameKind::Finalize,
        FrameKind::Cancel,
        FrameKind::Shutdown,
    ] {
        assert!(
            kinds_seen.contains(&kind),
            "missing frame vector for {}",
            kind_name(kind)
        );
    }
}

trait AllowsAttachments {
    fn allows_attachments_for_test(&self) -> bool;
}

impl AllowsAttachments for FrameHeader {
    fn allows_attachments_for_test(&self) -> bool {
        self.kind().allows_attachments()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

#[test]
fn correlation_cases_follow_new_versus_reused_rules() {
    let fixture = read_json(&fixture_root().join("frames/vectors.json"));
    for case in fixture["correlation_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let in_flight =
            usize::try_from(case["limits"]["in_flight"].as_u64().unwrap_or(16)).unwrap();
        let finalize_in_flight =
            usize::try_from(case["limits"]["finalize_in_flight"].as_u64().unwrap_or(4)).unwrap();
        let retired = usize::try_from(case["limits"]["retired"].as_u64().unwrap_or(16)).unwrap();
        let mut registry =
            CorrelationRegistry::new(in_flight, finalize_in_flight, retired).unwrap();
        for step in case["steps"].as_array().unwrap() {
            let action = step[0].as_str().unwrap();
            let id = CorrelationId::new(step[1].as_u64().unwrap()).unwrap();
            let expected = step[2].as_str().unwrap();
            let actual = match action {
                "admit" => describe_admit(registry.admit(id)),
                "admit_finalize" => describe_admit(registry.admit_finalize(id)),
                "result" => describe_reply(registry.complete(id)),
                "finalize_ack" => describe_reply(registry.complete_finalize(id)),
                "cancel" => match registry.cancel(id) {
                    Ok(true) => "cancelled",
                    Ok(false) => "not_pending",
                    Err(CorrelationError::Unknown) => "unknown",
                    Err(CorrelationError::WrongFamily) => "wrong_family",
                    Err(other) => panic!("{name}: unexpected {other:?}"),
                },
                other => panic!("{name}: unknown action {other}"),
            };
            assert_eq!(actual, expected, "{name}: {action} {}", id.get());
        }
    }
}

fn describe_admit(outcome: Result<(), CorrelationError>) -> &'static str {
    match outcome {
        Ok(()) => "ok",
        Err(CorrelationError::LiveReuse) => "live_reuse",
        Err(CorrelationError::RetiredReuse(_)) => "retired_reuse",
        Err(CorrelationError::AtCapacity) => "at_capacity",
        Err(CorrelationError::FinalizeAtCapacity) => "finalize_at_capacity",
        Err(CorrelationError::Unknown) => "unknown",
        Err(CorrelationError::WrongFamily) => "wrong_family",
        Err(other) => panic!("unexpected {other:?}"),
    }
}

fn describe_reply(outcome: Result<ReplyDisposition, CorrelationError>) -> &'static str {
    match outcome {
        Ok(ReplyDisposition::Accepted) => "accepted",
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Completed)) => "ignored_completed",
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Cancelled)) => "ignored_cancelled",
        Ok(ReplyDisposition::Ignored(_)) => "ignored_other",
        Err(CorrelationError::Unknown) => "unknown",
        Err(CorrelationError::WrongFamily) => "wrong_family",
        Err(other) => panic!("unexpected {other:?}"),
    }
}

#[test]
fn sequence_cases_distinguish_gaps_from_drops() {
    let fixture = read_json(&fixture_root().join("frames/vectors.json"));
    for case in fixture["sequence_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut tracker = SequenceTracker::new(4);
        let key = SequenceKey::Source {
            binding_id: "request-source".into(),
            exchange_id: "ex_01".into(),
            source_attempt_id: "att_01".into(),
            direction: Direction::Response,
        };
        let mut errors = Vec::new();
        let dropped_after = case.get("dropped_after").and_then(Value::as_u64);
        for record in case["records"].as_array().unwrap() {
            let sequence = record.as_u64().unwrap();
            if let Err(error) = tracker.record(key.clone(), sequence) {
                errors.push(match error {
                    SequenceError::Gap => "gap",
                    SequenceError::Regression => "regression",
                    SequenceError::Completed => "completed",
                    SequenceError::AtCapacity => "at_capacity",
                });
            }
            if dropped_after == Some(sequence) {
                tracker.mark_dropped(key.clone()).unwrap();
            }
        }
        let expected_errors: Vec<&str> = case["expected_errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(errors, expected_errors, "{name}");
        let integrity = tracker
            .complete(&key, case["complete"].as_u64().unwrap())
            .unwrap_or_else(|error| match error {
                SequenceError::Gap => ObservationIntegrity::Gap,
                other => panic!("{name}: {other:?}"),
            });
        let expected = match case["expected_integrity"].as_str().unwrap() {
            "complete" => ObservationIntegrity::Complete,
            "gap" => ObservationIntegrity::Gap,
            other => panic!("{other}"),
        };
        assert_eq!(integrity, expected, "{name}");
        assert_eq!(tracker.open_streams(), 0, "{name}");
    }
}

#[test]
fn completed_sequence_keys_are_rejected_while_tombstoned() {
    let mut tracker = SequenceTracker::new(1);
    let first = SequenceKey::Source {
        binding_id: "request-source".into(),
        exchange_id: "ex_01".into(),
        source_attempt_id: "att_01".into(),
        direction: Direction::Response,
    };
    assert_eq!(
        tracker.complete(&first, 0),
        Ok(ObservationIntegrity::Complete)
    );
    assert_eq!(
        tracker.record(first.clone(), 0),
        Err(SequenceError::Completed)
    );
    assert_eq!(
        tracker.mark_dropped(first.clone()),
        Err(SequenceError::Completed)
    );
    assert_eq!(tracker.complete(&first, 1), Err(SequenceError::Completed));

    let second = SequenceKey::Source {
        binding_id: "request-source".into(),
        exchange_id: "ex_02".into(),
        source_attempt_id: "att_02".into(),
        direction: Direction::Response,
    };
    assert_eq!(tracker.record(second, 0), Ok(()));
    assert_eq!(tracker.open_streams(), 1);
}

#[test]
fn sequence_preflight_is_nonmutating_and_drops_consume_the_supplied_value() {
    let mut tracker = SequenceTracker::new(1);
    let key = SequenceKey::Projection {
        binding_id: "request-source".into(),
        exchange_id: "ex_01".into(),
        observation_stream_id: "view_01".into(),
    };
    assert_eq!(tracker.check_record(&key, 3), Err(SequenceError::Gap));
    assert_eq!(tracker.next_sequence(&key), 0);
    assert_eq!(tracker.integrity(&key), ObservationIntegrity::Complete);

    assert_eq!(tracker.record_dropped(&key, 3), Err(SequenceError::Gap));
    assert_eq!(tracker.next_sequence(&key), 4);
    assert_eq!(tracker.integrity(&key), ObservationIntegrity::Gap);
    assert_eq!(
        tracker.record_dropped(&key, 3),
        Err(SequenceError::Regression)
    );
}

// ---- focused unit tests

#[test]
fn strict_decoding_rejects_duplicate_keys_nulls_and_unknown_fields() {
    let base =
        json!({"type": "cancel", "processing_protocol_version": 2, "reason_code": "deadline"});
    assert!(decode_value::<Cancel>(&base).is_ok());
    assert_eq!(
        decode::<Cancel>(br#"{"type":"cancel","processing_protocol_version":2,"reason_code":"deadline","reason_code":"deadline"}"#, MAX).unwrap_err(),
        ProtocolError::DuplicateKey
    );
    assert_eq!(
        decode::<Cancel>(
            br#"{"type":"cancel","processing_protocol_version":2,"reason_code":{"a":1,"a":2}}"#,
            MAX
        )
        .unwrap_err(),
        ProtocolError::DuplicateKey
    );
    let mut unknown = base.clone();
    unknown["extra"] = json!(1);
    assert_eq!(
        decode_value::<Cancel>(&unknown).unwrap_err(),
        ProtocolError::UnknownField
    );
    let mut null = base.clone();
    null["processing_protocol_version"] = Value::Null;
    assert_eq!(
        decode_value::<Cancel>(&null).unwrap_err(),
        ProtocolError::InvalidValue
    );
    assert_eq!(
        decode::<Cancel>(b"\xff", MAX).unwrap_err(),
        ProtocolError::InvalidJson
    );
    assert_eq!(
        decode::<Cancel>(b"[]", MAX).unwrap_err(),
        ProtocolError::InvalidValue
    );
    assert_eq!(
        decode::<Cancel>(b"{}{}", MAX).unwrap_err(),
        ProtocolError::InvalidJson
    );
    let oversized = vec![b' '; MAX + 1];
    assert_eq!(
        decode::<Cancel>(&oversized, MAX).unwrap_err(),
        ProtocolError::MetadataTooLarge
    );
    assert_eq!(
        decode::<Cancel>(b"{}", 1).unwrap_err(),
        ProtocolError::MetadataTooLarge
    );
}

#[test]
fn invocation_constructor_sets_the_fixed_tag_and_runs_full_validation() {
    let document = read_json(&fixture_root().join("vectors/invoke/active-http-request-unit.json"));
    let decoded: Invocation = decode_value(&document["metadata"]).expect("fixture invocation");
    let input = InvocationInput::from(decoded.clone());
    let rebuilt = Invocation::new(input.clone()).expect("checked construction");
    assert_eq!(rebuilt, decoded);
    let encoded = encode(&rebuilt, MAX).expect("encoded invocation");
    assert_eq!(
        serde_json::from_slice::<Value>(&encoded).expect("JSON")["type"],
        "invoke"
    );

    let mut invalid = input;
    invalid.event = Event::AccessRequestContext;
    assert_eq!(
        Invocation::new(invalid),
        Err(ProtocolError::PayloadEventMismatch)
    );
}

#[test]
fn active_response_payload_constructors_pin_unpublished_fences() {
    let http_document =
        read_json(&fixture_root().join("vectors/invoke/active-http-response-unit.json"));
    let http: Invocation = decode_value(&http_document["metadata"]).expect("HTTP response");
    let Payload::HttpResponse(expected_http) = http.payload else {
        panic!("HTTP response payload");
    };
    let rebuilt_http = HttpResponsePayload::unpublished(
        expected_http.status,
        expected_http.http_version,
        expected_http.headers.clone(),
        expected_http.trailers.clone(),
        expected_http.content.clone(),
    )
    .expect("checked finite response");
    assert_eq!(rebuilt_http, expected_http);
    assert_eq!(
        rebuilt_http.publication_state,
        PublicationState::HeadUncommitted
    );

    for vector in [
        "active-stream-message-server-websocket-text",
        "active-stream-message-server-websocket-binary",
        "active-stream-message-server",
        "active-stream-message-server-grpc",
        "active-stream-message-server-sse",
    ] {
        let document = read_json(&fixture_root().join(format!("vectors/invoke/{vector}.json")));
        let invocation: Invocation = decode_value(&document["metadata"]).expect(vector);
        let Payload::LogicalMessage(expected) = invocation.payload else {
            panic!("logical server payload");
        };
        let rebuilt = LogicalMessagePayload::unpublished_server_data(
            expected.framing.clone(),
            expected.message_type,
            expected.content.clone().expect("data content"),
        )
        .expect("checked server message");
        assert_eq!(rebuilt, expected, "{vector}");
        assert_eq!(rebuilt.direction, StreamDirection::Server, "{vector}");
        assert_eq!(
            rebuilt.publication_state,
            PublicationState::MessageUncommitted,
            "{vector}"
        );
    }

    let bad_websocket = LogicalMessagePayload::unpublished_server_data(
        Framing {
            profile: FramingProfile::Websocket,
            profile_version: 1,
            message_encoding: "identity".to_owned(),
            compressed_on_wire: false,
        },
        None,
        ContentDescriptor {
            attachment: Some("content".to_owned()),
            media_type: Some("text/plain".to_owned()),
            representation: Representation::LogicalMessage,
            completeness: Completeness::Complete,
            content_codings: None,
            payload_profile: None,
        },
    );
    assert_eq!(bad_websocket, Err(ProtocolError::InvalidInvocation));
}

#[test]
fn stream_view_completion_constructor_preserves_profile_outcome_semantics() {
    let client_document = read_json(
        &fixture_root().join("vectors/invoke/observe-stream-view-complete-client-connect.json"),
    );
    let client_invocation: Invocation =
        decode_value(&client_document["metadata"]).expect("client stream view completion");
    let Payload::StreamViewComplete(client_expected) = client_invocation.payload else {
        panic!("client stream view completion");
    };
    let client_rebuilt = StreamViewCompletePayload::client(
        client_expected.framing.clone(),
        client_expected.source_sequence,
        client_expected.view_outcome,
        client_expected.observation_integrity,
        client_expected.last_sequence.0,
        client_expected.final_revision.clone(),
    )
    .expect("checked client stream view completion");
    assert_eq!(client_rebuilt, client_expected);

    for vector in [
        "observe-stream-view-complete-server-connect",
        "observe-stream-view-complete-server-sse",
    ] {
        let document = read_json(&fixture_root().join(format!("vectors/invoke/{vector}.json")));
        let invocation: Invocation = decode_value(&document["metadata"]).expect(vector);
        let Payload::StreamViewComplete(expected) = invocation.payload else {
            panic!("server stream view completion");
        };
        let rebuilt = StreamViewCompletePayload::server(
            expected.framing.clone(),
            expected.source_sequence,
            expected.view_outcome,
            expected.observation_integrity,
            expected.last_sequence.0,
            expected.final_revision.clone(),
        )
        .expect("checked stream view completion");
        assert_eq!(rebuilt, expected, "{vector}");
    }

    let revision = Revision {
        unit_id: "unit_01".to_owned(),
        number: 0,
        revision_token: "0123456789abcdef0123456789abcdef".to_owned(),
    };
    assert_eq!(
        StreamViewCompletePayload::server(
            Framing {
                profile: FramingProfile::Sse,
                profile_version: 1,
                message_encoding: "identity".to_owned(),
                compressed_on_wire: false,
            },
            0,
            StreamViewOutcome::Delivered,
            ObservationIntegrity::Complete,
            Some(0),
            revision,
        ),
        Err(ProtocolError::InvalidInvocation)
    );

    assert_eq!(
        StreamViewCompletePayload::client(
            Framing {
                profile: FramingProfile::Connect,
                profile_version: 1,
                message_encoding: "identity".to_owned(),
                compressed_on_wire: false,
            },
            0,
            StreamViewOutcome::Delivered,
            ObservationIntegrity::Complete,
            Some(0),
            Revision {
                unit_id: "unit_02".to_owned(),
                number: 0,
                revision_token: "0123456789abcdef0123456789abcdef".to_owned(),
            },
        ),
        Err(ProtocolError::InvalidInvocation)
    );
}

#[test]
fn encode_round_trips_and_bounds_output() {
    let cancel = Cancel::new(CancelReason::ChainTerminated);
    let bytes = encode(&cancel, MAX).unwrap();
    assert_eq!(decode::<Cancel>(&bytes, MAX).unwrap(), cancel);
    assert_eq!(
        encode(&cancel, 4).unwrap_err(),
        ProtocolError::EncodingFailed
    );
    let shutdown = Shutdown::new(ShutdownMode::Drain, 0, "reload");
    assert_eq!(
        encode(&shutdown, MAX).unwrap_err(),
        ProtocolError::InvalidValue
    );
}

#[test]
fn nullable_requires_presence_but_accepts_null() {
    let doc = read_json(&fixture_root().join("vectors/invoke/active-http-request-unit.json"));
    let mut metadata = doc["metadata"].clone();
    metadata["execution_context"] = Value::Null;
    let invocation: Invocation = decode_value(&metadata).unwrap();
    assert_eq!(invocation.execution_context().unwrap(), None);
    let encoded: Value = serde_json::from_slice(&encode(&invocation, MAX).unwrap()).unwrap();
    assert_eq!(encoded["execution_context"], Value::Null);
    assert!(!encoded.as_object().unwrap().contains_key("view"));
    metadata
        .as_object_mut()
        .unwrap()
        .remove("execution_context");
    assert_eq!(
        decode_value::<Invocation>(&metadata).unwrap_err(),
        ProtocolError::MissingField
    );
}

#[test]
fn design_examples_round_trip_exactly() {
    for (message, name) in [
        ("hello", "active-design-example"),
        ("hello_ack", "design-example"),
        ("result", "effects-replace-and-continue-design-example"),
        ("result", "processed"),
        ("result", "failure-retryable"),
        ("finalize", "commit"),
        ("finalize", "abort"),
    ] {
        let doc = read_json(&fixture_root().join(format!("vectors/{message}/{name}.json")));
        let metadata = &doc["metadata"];
        let encoded: Value = match message {
            "hello" => serde_json::from_slice(
                &encode(&decode_value::<Hello>(metadata).unwrap(), MAX).unwrap(),
            )
            .unwrap(),
            "hello_ack" => serde_json::from_slice(
                &encode(&decode_value::<HelloAck>(metadata).unwrap(), MAX).unwrap(),
            )
            .unwrap(),
            "result" => serde_json::from_slice(
                &encode(&decode_value::<ResultMessage>(metadata).unwrap(), MAX).unwrap(),
            )
            .unwrap(),
            "finalize" => serde_json::from_slice(
                &encode(&decode_value::<Finalize>(metadata).unwrap(), MAX).unwrap(),
            )
            .unwrap(),
            _ => unreachable!(),
        };
        assert_eq!(&encoded, metadata, "{message}/{name}");
    }
}

#[test]
fn required_features_derive_from_binding_grants() {
    let doc = read_json(&fixture_root().join("vectors/hello/active-design-example.json"));
    let hello: Hello = decode_value(&doc["metadata"]).unwrap();
    assert_eq!(
        derive_required_features(SessionClass::Active, &hello.bindings),
        vec![
            Feature::Cancellation,
            Feature::GracefulShutdown,
            Feature::WholeUnitReplacement
        ]
    );
    let rebuilt = Hello::new(
        hello.session.clone(),
        hello.caller.clone(),
        hello.limits,
        hello.bindings.clone(),
    );
    assert_eq!(rebuilt, hello);
    let ack = HelloAck::accept_all(&hello, "screen-a");
    let session = negotiate(&hello, &ack).unwrap();
    assert_eq!(session.bindings.len(), 2);
    assert_eq!(session.limits, hello.limits);
    assert!(session.binding("http-screen").is_some());
}

#[test]
fn sensitive_containers_do_not_reveal_content() {
    let descriptors = vec![
        AttachmentDescriptor {
            id: "a".into(),
            kind: AttachmentKind::Content,
            length: 3,
        },
        AttachmentDescriptor {
            id: "b".into(),
            kind: AttachmentKind::SensitiveOutput,
            length: 0,
        },
    ];
    let mut attachments =
        SensitiveAttachments::split(&descriptors, Zeroizing::new(b"xyz".to_vec())).unwrap();
    assert_eq!(attachments.len(), 2);
    assert_eq!(attachments.attachment_len("a"), Some(3));
    assert_eq!(attachments.expose("a", <[u8]>::len), Some(3));
    let debug = format!("{attachments:?}");
    assert!(!debug.contains("xyz"), "{debug}");
    let taken = attachments.take("a").unwrap();
    assert!(!format!("{taken:?}").contains("xyz"));
    assert_eq!(taken.into_zeroizing().as_slice(), b"xyz");
    assert!(attachments.get("a").is_none());
    assert_eq!(
        SensitiveAttachments::split(&descriptors, Zeroizing::new(b"xy".to_vec())).unwrap_err(),
        ProtocolError::AttachmentLengthMismatch
    );
    assert_eq!(
        SensitiveAttachments::split(&descriptors, Zeroizing::new(b"xyzw".to_vec())).unwrap_err(),
        ProtocolError::AttachmentLengthMismatch
    );
}

#[test]
fn registries_map_unknown_codes_to_other() {
    assert_eq!(
        classify_error_code("durable_timeout"),
        CodeClass::Known(KnownErrorCode::DurableTimeout)
    );
    assert_eq!(classify_error_code("vendor_specific"), CodeClass::Other);
    assert_eq!(classify_error_code("Bad"), CodeClass::Invalid);
    assert_eq!(error_code_label("vendor_specific"), "other");
    assert_eq!(error_code_label("deadline"), "deadline");
    assert_eq!(
        classify_reason_code("clean"),
        CodeClass::Known(KnownReasonCode::Clean)
    );
    assert_eq!(reason_code_label("something_else"), "other");
    for code in KnownErrorCode::ALL {
        assert!(bounds::is_code(code.as_str()));
    }
    for code in KnownReasonCode::ALL {
        assert!(bounds::is_code(code.as_str()));
    }
    assert_eq!(
        ProtocolErrorCode::from(ProtocolError::StaleRevision),
        ProtocolErrorCode::StaleRevision
    );
    assert_eq!(
        ProtocolErrorCode::from(ProtocolError::EncodingFailed),
        ProtocolErrorCode::Other
    );
    assert_eq!(
        ProtocolError::StaleRevision.to_string(),
        "processor protocol error: stale_revision"
    );
}

#[test]
fn every_event_has_a_stage_and_exact_wire_name() {
    for event in Event::ALL {
        assert!(
            Stage::ALL.iter().any(|stage| event.allows_stage(*stage)),
            "{}",
            event.as_str()
        );
        let encoded = serde_json::to_value(event).unwrap();
        assert_eq!(encoded, Value::String(event.as_str().to_owned()));
        assert_eq!(event.is_view_event(), !event.is_lifecycle());
    }
    for view in ObservationView::ALL {
        assert!(Event::ALL.iter().any(|event| view.allows_event(*event)));
        assert!(!view.allows_event(Event::ExchangeDeliveryComplete));
    }
    assert!(SyntheticKind::HttpResponse.allows_stage(Stage::ConnectRequest));
    assert!(!SyntheticKind::HttpResponse.allows_stage(Stage::EstablishedStream));
    assert!(SyntheticKind::StreamServerMessages.allows_stage(Stage::EstablishedStream));
}

#[test]
fn finalize_ack_validates_against_its_attempt() {
    let commit = Finalize::commit(
        "op_1",
        "unit_1",
        3,
        "0f34b9a8160c481c8a07919fe75950df",
        ForwardingOutcome::PublicationStarted,
    );
    assert!(encode(&commit, MAX).is_ok());
    let ack = FinalizeAck::new("op_1", FinalizeAction::Commit, FinalizeState::Conflict);
    assert!(ack.validate_against(&commit).is_ok());
    assert!(FinalizeState::Conflict.is_health_signal());
    assert!(!FinalizeState::NotPrepared.is_health_signal());
    let abort = Finalize::abort("op_1", AbortReason::NoResult);
    assert_eq!(
        ack.validate_against(&abort).unwrap_err(),
        ProtocolError::IdentityMismatch
    );
    assert_eq!(
        FinalizeAck::new("op_1", FinalizeAction::Abort, FinalizeState::Committed)
            .validate()
            .unwrap_err(),
        ProtocolError::InvalidFinalization
    );
}

#[test]
fn identity_projection_round_trips_checked_values() {
    let wire = IdentityProjection::Authenticated {
        principal: PrincipalProjection {
            authority: "workspace".into(),
            id: "user@example.test".into(),
            kind: PrincipalKindProjection::ServiceAccount,
        },
        groups: vec![
            GroupProjection {
                authority: "workspace".into(),
                id: "a".into(),
            },
            GroupProjection {
                authority: "workspace".into(),
                id: "b".into(),
            },
        ],
    };
    let checked = wire.checked().unwrap();
    assert_eq!(IdentityProjection::from_checked(&checked), wire);
    let unsorted = IdentityProjection::Authenticated {
        principal: PrincipalProjection {
            authority: "workspace".into(),
            id: "u".into(),
            kind: PrincipalKindProjection::User,
        },
        groups: vec![
            GroupProjection {
                authority: "workspace".into(),
                id: "b".into(),
            },
            GroupProjection {
                authority: "workspace".into(),
                id: "a".into(),
            },
        ],
    };
    assert_eq!(
        unsorted.checked().unwrap_err(),
        ProtocolError::InvalidCheckedValue
    );
    assert_eq!(
        IdentityProjection::Disabled.checked().unwrap(),
        access_identity::ProviderIdentityProjection::Disabled
    );
}

const DYNAMIC_ATTACHMENT_MARKER: &str = "attachment-private-marker";

struct DynamicProductFacts(&'static str);

fn dynamic_identity_limits() -> access_identity::DynamicIdentityLimits {
    access_identity::DynamicIdentityLimits::new(
        access_identity::AuthorityId::new("workloads").unwrap(),
        24,
        3,
        12,
    )
    .unwrap()
}

fn dynamic_identity(
    principal: &str,
    kind: access_identity::PrincipalKind,
    groups: &[&str],
) -> access_identity::IdentityContext {
    use access_identity::{
        AuthenticatedIdentity, AuthorityId, GroupId, GroupRef, IdentityAttachment, IdentityContext,
        IdentityStamp, PrincipalId, PrincipalRef,
    };

    let authority = AuthorityId::new("workloads").unwrap();
    IdentityContext::Authenticated(
        AuthenticatedIdentity::dynamic(
            PrincipalRef::new(
                authority.clone(),
                PrincipalId::new(principal).unwrap(),
                kind,
            ),
            groups
                .iter()
                .map(|group| GroupRef::new(authority.clone(), GroupId::new(*group).unwrap()))
                .collect(),
            None,
            IdentityStamp::new([0xa5; 32]),
            Some(IdentityAttachment::new(std::sync::Arc::new(
                DynamicProductFacts(DYNAMIC_ATTACHMENT_MARKER),
            ))),
            &dynamic_identity_limits(),
        )
        .unwrap(),
    )
}

/// Serializes the complete `identity` member exactly as an envelope does.
fn identity_member_json(identity: &access_identity::IdentityContext) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct IdentityMember {
        identity: IdentityProjection,
    }

    serde_json::to_vec(&IdentityMember {
        identity: IdentityProjection::from_checked(
            &access_identity::ProviderIdentityProjection::from(identity),
        ),
    })
    .unwrap()
}

const LARGEST_DYNAMIC_GROUPS: [&str; 3] = ["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"];

#[test]
fn dynamic_identity_projection_fits_its_declared_ceiling() {
    use access_identity::{IdentityContext, PrincipalKind, ResourceProjection};

    let ceiling = dynamic_identity_limits().max_provider_projection_bytes();
    let wire_bytes =
        |identity: &IdentityContext| u64::try_from(identity_member_json(identity).len()).unwrap();

    // The largest identity the ceilings admit serializes to exactly the
    // declared bound; every smaller identity fits beneath it.
    let largest = dynamic_identity(
        &"p".repeat(24),
        PrincipalKind::ServiceAccount,
        &LARGEST_DYNAMIC_GROUPS,
    );
    assert_eq!(wire_bytes(&largest), ceiling);
    for smaller in [
        dynamic_identity(
            &"p".repeat(24),
            PrincipalKind::User,
            &LARGEST_DYNAMIC_GROUPS,
        ),
        dynamic_identity("p", PrincipalKind::System, &["a"]),
        dynamic_identity("p", PrincipalKind::ServiceAccount, &[]),
        IdentityContext::Disabled,
        IdentityContext::Anonymous,
    ] {
        assert!(wire_bytes(&smaller) < ceiling);
    }
    assert_eq!(
        ResourceProjection::default()
            .with_dynamic_identities(&dynamic_identity_limits())
            .max_provider_projection_bytes,
        wire_bytes(&largest)
    );
}

#[test]
fn dynamic_identity_projection_omits_the_attachment_and_stamp() {
    use access_identity::{
        AuthenticatedIdentity, IdentityAttachment, PrincipalKind, ProviderIdentityProjection,
    };

    let identity = dynamic_identity(
        &"p".repeat(24),
        PrincipalKind::ServiceAccount,
        &LARGEST_DYNAMIC_GROUPS,
    );
    // The product still reads its attachment from the checked context.
    assert_eq!(
        identity
            .authenticated()
            .and_then(AuthenticatedIdentity::attachment)
            .and_then(IdentityAttachment::downcast_ref::<DynamicProductFacts>)
            .map(|facts| facts.0),
        Some(DYNAMIC_ATTACHMENT_MARKER)
    );

    // The wire shape carries the checked principal and groups only.
    let wire = String::from_utf8(identity_member_json(&identity)).unwrap();
    assert!(wire.starts_with(
        r#"{"identity":{"state":"authenticated","principal":{"authority":"workloads","id":""#
    ));
    assert!(!wire.contains(DYNAMIC_ATTACHMENT_MARKER));
    assert!(!wire.contains("attachment"));
    assert!(!wire.contains("stamp"));
    assert!(!wire.contains("a5a5"));
    let projection = IdentityProjection::from_checked(&ProviderIdentityProjection::from(&identity));
    assert_eq!(
        projection.checked().unwrap(),
        ProviderIdentityProjection::from(&identity)
    );
    let value = serde_json::to_value(&projection).unwrap();
    let mut members = value.as_object().unwrap().keys().collect::<Vec<_>>();
    members.sort();
    assert_eq!(members, ["groups", "principal", "state"]);
}

#[test]
fn protocol_limits_only_lower_ceilings() {
    let limits = SessionLimits {
        metadata_bytes: 1024,
        attachment_count: 4,
        attachment_bytes_each: 10,
        attachment_bytes_total: 20,
        in_flight: 1,
        finalize_in_flight: 0,
        in_flight_bytes: 1044,
    };
    let effective = ProtocolLimits::from_session(limits);
    assert_eq!(effective.metadata_bytes, 1024);
    assert_eq!(effective.attachment_count, 4);
    assert_eq!(
        ProtocolLimits::CEILING.metadata_bytes,
        bounds::MAX_METADATA_BYTES
    );
    assert!(limits.validate().is_ok());
    let raised = SessionLimits {
        attachment_count: 257,
        ..limits
    };
    assert_eq!(raised.validate().unwrap_err(), ProtocolError::InvalidLimits);
    assert!(limits.within(SessionLimits {
        in_flight: 2,
        ..limits
    }));
    assert!(
        !SessionLimits {
            in_flight: 2,
            ..limits
        }
        .within(limits)
    );
}

#[test]
fn attachment_ceilings_are_bounded_by_the_frame_region() {
    let doc = read_json(&fixture_root().join("vectors/hello/active-design-example.json"));
    let hello: Hello = decode_value(&doc["metadata"]).unwrap();
    let limits = hello.limits;
    assert!(limits.validate().is_ok());
    let above = SessionLimits {
        attachment_bytes_total: bounds::MAX_ATTACHMENT_BYTES + 1,
        ..limits
    };
    assert_eq!(above.validate().unwrap_err(), ProtocolError::InvalidLimits);
    let each_above = SessionLimits {
        attachment_bytes_each: bounds::MAX_ATTACHMENT_BYTES + 1,
        attachment_bytes_total: bounds::MAX_ATTACHMENT_BYTES + 1,
        ..limits
    };
    assert_eq!(
        each_above.validate().unwrap_err(),
        ProtocolError::InvalidLimits
    );
    let at_ceiling = SessionLimits {
        attachment_bytes_each: bounds::MAX_ATTACHMENT_BYTES,
        attachment_bytes_total: bounds::MAX_ATTACHMENT_BYTES,
        in_flight_bytes: bounds::MAX_ATTACHMENT_BYTES,
        ..limits
    };
    assert_eq!(
        at_ceiling.validate().unwrap_err(),
        ProtocolError::InvalidLimits
    );
    let exactly_representable = SessionLimits {
        attachment_bytes_each: bounds::MAX_ATTACHMENT_BYTES - limits.metadata_bytes,
        attachment_bytes_total: bounds::MAX_ATTACHMENT_BYTES - limits.metadata_bytes,
        in_flight_bytes: bounds::MAX_ATTACHMENT_BYTES,
        ..limits
    };
    assert!(exactly_representable.validate().is_ok());
    let starved_pool = SessionLimits {
        in_flight_bytes: limits.metadata_bytes + limits.attachment_bytes_total - 1,
        ..limits
    };
    assert_eq!(
        starved_pool.validate().unwrap_err(),
        ProtocolError::InvalidLimits
    );
    assert_eq!(
        ProtocolLimits::CEILING.attachment_bytes_total,
        bounds::MAX_ATTACHMENT_BYTES
    );
    let effective = ProtocolLimits::from_session(above);
    assert_eq!(
        effective.attachment_bytes_total,
        bounds::MAX_ATTACHMENT_BYTES
    );
    assert_eq!(bounds::MAX_ATTACHMENT_BYTES, u64::from(u32::MAX));
}

#[test]
fn metadata_only_binding_rejects_mixed_content_events() {
    let doc = read_json(&fixture_root().join("vectors/hello/active-full.json"));
    let mut hello = doc["metadata"].clone();
    let gate = hello["bindings"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|binding| binding["id"] == "connect-gate")
        .unwrap();
    gate["events"] = json!(["access.request.context", "http.request.unit"]);
    gate["stages"] = json!(["connect_request", "ordinary_http"]);
    assert_eq!(
        decode_value::<Hello>(&hello),
        Err(ProtocolError::InvalidBinding)
    );
}

#[test]
fn invocation_profile_and_selected_headers_are_bound_exactly() {
    let document = read_json(&fixture_root().join("vectors/invoke/active-http-request-unit.json"));
    let invocation: Invocation = decode_value(&document["metadata"]).unwrap();
    let hello: Hello = decode_value(&document["context"]["hello"]).unwrap();
    let ack: HelloAck = decode_value(&document["context"]["hello_ack"]).unwrap();
    let session = negotiate(&hello, &ack).unwrap();
    assert!(validate_invocation(&invocation, &session, ProtocolLimits::CEILING).is_ok());

    let mut wrong_profile = hello.clone();
    let binding = wrong_profile
        .bindings
        .iter_mut()
        .find(|binding| binding.id() == invocation.binding_id)
        .unwrap();
    match binding {
        Binding::ContentProcess(binding) => {
            binding.profile_selection = ActiveProfileSelection::Exact {
                profile: "different.profile@1".to_owned(),
            };
        }
        Binding::TrafficObserve(_) => unreachable!(),
    }
    let wrong_profile = negotiate(
        &wrong_profile,
        &HelloAck::accept_all(&wrong_profile, "receiver"),
    )
    .unwrap();
    assert_eq!(
        validate_invocation(&invocation, &wrong_profile, ProtocolLimits::CEILING).unwrap_err(),
        ProtocolError::UnknownBinding
    );

    let mut missing_header = hello.clone();
    let binding = missing_header
        .bindings
        .iter_mut()
        .find(|binding| binding.id() == invocation.binding_id)
        .unwrap();
    match binding {
        Binding::ContentProcess(binding) => binding.selected_headers.remove(0),
        Binding::TrafficObserve(_) => unreachable!(),
    };
    let missing_header = negotiate(
        &missing_header,
        &HelloAck::accept_all(&missing_header, "receiver"),
    )
    .unwrap();
    assert_eq!(
        validate_invocation(&invocation, &missing_header, ProtocolLimits::CEILING).unwrap_err(),
        ProtocolError::UnknownBinding
    );
}

#[test]
fn invocation_and_synthetic_debug_never_reveal_header_or_url_values() {
    let doc = read_json(
        &fixture_root().join("vectors/invoke/active-http-request-unit-finalization.json"),
    );
    let mut metadata = doc["metadata"].clone();
    metadata["payload"]["headers"] = json!([
        ["host", "example.invalid"],
        ["x-secret-header", "hunter2-header-value"]
    ]);
    metadata["payload"]["trailers"] = json!([["x-checksum", "trailer-value"]]);
    metadata["payload"]["url"] = json!("https://example.invalid/v1/responses?token=querysecret");
    metadata["destination"]["url"] = json!("https://example.invalid/connect?token=querysecret");
    metadata["execution_context"] = json!("external");
    let invocation: Invocation = decode_value(&metadata).unwrap();
    let debug = format!("{invocation:?}");
    for revealed in [
        "hunter2-header-value",
        "x-secret-header",
        "trailer-value",
        "querysecret",
        "checked-principal",
        "\"external\"",
    ] {
        assert!(!debug.contains(revealed), "{revealed} in {debug}");
    }
    for kept in [
        "binding_id",
        "op_usage_01",
        "OrdinaryHttp",
        "header_count: 2",
        "trailer_count: 1",
        "execution_context_present: true",
        "attachment_count: 1",
    ] {
        assert!(debug.contains(kept), "{kept} missing from {debug}");
    }

    let response = SyntheticHttpResponse {
        status: 403,
        headers: vec![("x-reason".to_owned(), "secret-reason".to_owned())],
        body: Some("body".to_owned()),
        connection: Connection::Close,
    };
    let debug = format!("{response:?}");
    assert!(!debug.contains("secret-reason"), "{debug}");
    assert!(debug.contains("header_count: 1"), "{debug}");
    assert!(
        format!(
            "{:?}",
            Payload::HttpRequest(HttpRequestPayload {
                method: "POST".to_owned(),
                url: "https://example.invalid/?q=1".to_owned(),
                http_version: HttpVersion::Http2,
                headers: vec![("a".to_owned(), "hidden".to_owned())],
                trailers: Vec::new(),
                content: ContentDescriptor {
                    attachment: None,
                    media_type: None,
                    representation: Representation::CanonicalIdentity,
                    completeness: Completeness::Complete,
                    content_codings: None,
                    payload_profile: None,
                },
            })
        )
        .contains("url_len: 28")
    );
}

#[test]
fn synthetic_http_responses_forbid_runtime_owned_representation_and_framing_headers() {
    assert_eq!(
        FORBIDDEN_SYNTHETIC_HEADERS,
        [
            "connection",
            "content-encoding",
            "content-length",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ]
    );
}

#[test]
fn nested_identity_debug_never_reveals_identifiers() {
    let principal = PrincipalProjection {
        authority: "sentinel-authority".into(),
        id: "sentinel-principal".into(),
        kind: PrincipalKindProjection::User,
    };
    let group = GroupProjection {
        authority: "sentinel-group-authority".into(),
        id: "sentinel-group".into(),
    };
    for debug in [format!("{principal:?}"), format!("{group:?}")] {
        assert!(!debug.contains("sentinel"), "{debug}");
        assert!(debug.contains("_len"), "{debug}");
    }
}

#[test]
fn destination_and_payload_urls_must_share_the_checked_origin() {
    let doc = read_json(&fixture_root().join("vectors/invoke/active-http-request-unit.json"));
    let mut metadata = doc["metadata"].clone();
    metadata["destination"]["url"] = json!("https://attacker.invalid/connect");
    assert_eq!(
        decode_value::<Invocation>(&metadata).unwrap_err(),
        ProtocolError::InvalidCheckedValue
    );

    let mut metadata = doc["metadata"].clone();
    metadata["payload"]["url"] = json!("https://attacker.invalid/v1/responses");
    assert_eq!(
        decode_value::<Invocation>(&metadata).unwrap_err(),
        ProtocolError::InvalidCheckedValue
    );

    let mut metadata = doc["metadata"].clone();
    metadata["destination"]["port"] = json!(8443);
    assert_eq!(
        decode_value::<Invocation>(&metadata).unwrap_err(),
        ProtocolError::InvalidCheckedValue
    );

    let mut metadata = doc["metadata"].clone();
    metadata["destination"]["port"] = json!(8443);
    metadata["destination"]["url"] = json!("https://example.invalid:8443/connect");
    metadata["payload"]["url"] = json!("https://example.invalid:8443/v1/responses");
    assert!(decode_value::<Invocation>(&metadata).is_ok());
}

#[test]
fn end_stream_requires_connect_or_grpc_and_complete_terminal_content() {
    let doc = read_json(
        &fixture_root().join("vectors/invoke/observe-stream-message-server-end-stream.json"),
    );
    let mut metadata = doc["metadata"].clone();
    metadata["payload"]["framing"]["profile"] = json!("sse");
    assert_eq!(
        decode_value::<Invocation>(&metadata).unwrap_err(),
        ProtocolError::InvalidInvocation
    );

    let mut metadata = doc["metadata"].clone();
    metadata["payload"]["content"] = json!({
        "representation": "logical_message",
        "completeness": "truncated"
    });
    assert_eq!(
        decode_value::<Invocation>(&metadata).unwrap_err(),
        ProtocolError::InvalidInvocation
    );
}

#[test]
fn synthetic_connection_disposition_is_constrained_by_stage() {
    for stage in [Stage::OrdinaryHttp, Stage::ResponseHeadUncommitted] {
        assert!(Connection::KeepAlive.allows_stage(stage));
        assert!(Connection::Close.allows_stage(stage));
    }
    for stage in [Stage::ConnectRequest, Stage::HeldStreamHead] {
        assert!(!Connection::KeepAlive.allows_stage(stage));
        assert!(Connection::Close.allows_stage(stage));
    }
}

#[test]
fn attachment_split_is_linear_and_exact_by_offset() {
    let descriptors: Vec<AttachmentDescriptor> = (0..64_u64)
        .map(|index| AttachmentDescriptor {
            id: format!("a{index}"),
            kind: AttachmentKind::Content,
            length: index % 5,
        })
        .collect();
    let total: usize = descriptors
        .iter()
        .map(|descriptor| usize::try_from(descriptor.length).unwrap())
        .sum();
    let raw: Vec<u8> = (0..total)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let attachments =
        SensitiveAttachments::split(&descriptors, Zeroizing::new(raw.clone())).unwrap();
    let mut offset = 0;
    for descriptor in &descriptors {
        let length = usize::try_from(descriptor.length).unwrap();
        assert_eq!(
            attachments.expose(&descriptor.id, <[u8]>::to_vec).unwrap(),
            raw[offset..offset + length]
        );
        offset += length;
    }
}

#[test]
fn effective_request_phases_require_projection_identity_and_checked_binding() {
    for name in ["head", "body-chunk", "trailers"] {
        let mut vector = read_json(
            &fixture_root().join(format!("vectors/invoke/observe-http-request-{name}.json")),
        );
        vector["metadata"]["view"] = json!("effective_upstream");
        vector["metadata"]["observation_stream_id"] = json!("effective_request_1");
        vector["metadata"]["current_revision"] = json!({"unit_id":"unit_01","number":3,"revision_token":"0f34b9a8160c481c8a07919fe75950df"});
        let binding_id = vector["metadata"]["binding_id"]
            .as_str()
            .unwrap()
            .to_owned();
        for binding in vector["context"]["hello"]["bindings"]
            .as_array_mut()
            .unwrap()
        {
            if binding["id"] == binding_id {
                binding["view"] = json!("effective_upstream");
            }
        }
        assert_eq!(run_vector(&vector), Ok(()), "{name}");
        for field in ["observation_stream_id", "current_revision", "sequence"] {
            let mut invalid = vector.clone();
            invalid["metadata"].as_object_mut().unwrap().remove(field);
            assert!(run_vector(&invalid).is_err(), "{name} missing {field}");
        }
        let mut invalid = vector.clone();
        invalid["metadata"]["view"] = json!("normalized_downstream");
        assert!(
            run_vector(&invalid).is_err(),
            "{name} source identity confusion"
        );
        let mut invalid = vector;
        invalid["metadata"]["provenance"]["last_producer"] = json!("");
        assert!(
            run_vector(&invalid).is_err(),
            "{name} invalid provenance producer"
        );
    }
    for event in [
        Event::HttpResponseHead,
        Event::HttpResponseBodyChunk,
        Event::HttpResponseTrailers,
    ] {
        assert!(!ObservationView::EffectiveUpstream.allows_event(event));
        assert!(!ObservationView::EffectiveDownstream.allows_event(event));
    }
}

#[test]
fn sequence_subscriptions_isolate_binding_completion_and_integrity() {
    for projection in [false, true] {
        let key = |binding: &str| {
            if projection {
                SequenceKey::Projection {
                    binding_id: binding.into(),
                    exchange_id: "ex".into(),
                    observation_stream_id: "view".into(),
                }
            } else {
                SequenceKey::Source {
                    binding_id: binding.into(),
                    exchange_id: "ex".into(),
                    source_attempt_id: "attempt".into(),
                    direction: Direction::Response,
                }
            }
        };
        let first = key("raw");
        let second = key("logical");
        let mut tracker = SequenceTracker::new(2);
        assert_eq!(tracker.record(first.clone(), 0), Ok(()));
        assert_eq!(tracker.record(second.clone(), 0), Ok(()));
        assert_eq!(
            tracker.complete(&first, 1),
            Ok(ObservationIntegrity::Complete)
        );
        assert_eq!(
            tracker.record(first.clone(), 2),
            Err(SequenceError::Completed)
        );
        assert_eq!(tracker.record(second.clone(), 1), Ok(()));
        assert_eq!(
            tracker.record(second.clone(), 1),
            Err(SequenceError::Regression)
        );
        assert_eq!(tracker.check_record(&second, 3), Err(SequenceError::Gap));
        assert_eq!(tracker.next_sequence(&second), 2);
        assert_eq!(
            tracker.complete(&second, 2),
            Ok(ObservationIntegrity::Complete)
        );
        let mut tracker = SequenceTracker::new(2);
        tracker.record(first.clone(), 0).unwrap();
        tracker.record(second.clone(), 0).unwrap();
        tracker.mark_dropped(first.clone()).unwrap();
        assert_eq!(tracker.integrity(&first), ObservationIntegrity::Gap);
        assert_eq!(tracker.integrity(&second), ObservationIntegrity::Complete);
        assert_eq!(tracker.record(second, 1), Ok(()));
    }
}
