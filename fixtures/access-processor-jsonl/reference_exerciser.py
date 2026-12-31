#!/usr/bin/env python3
"""Stdlib-only processor_jsonl_v1 corpus checker and sequential child."""

import argparse
import json
import re
import sys
from pathlib import Path

PROFILE = "processor_jsonl_v1"
VERSION = 2
ENVELOPE = 4096
MAX_SAFE = (1 << 53) - 1
MAX_U32 = (1 << 32) - 1
MAX_LIST = 256
HTTP_VERSIONS = ("1.0", "1.1", "2", "3")
FLOWS = ("continue", "allow_terminal", "deny", "synthesize")
REQUEST_FLOWS = ("continue", "allow_terminal", "deny")
REPRESENTATIONS = ("canonical_identity", "preserved_content_coded", "logical_message")
COVERAGE = ("complete", "partial", "opaque", "malformed", "unsupported")
TCHAR = frozenset("!#$%&'*+-.^_`|~")
CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
CONTEXT = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
REVISION_TOKEN = re.compile(r"^[0-9a-f]{32}$")


class Invalid(Exception):
    """Worker-fatal codec, framing, startup, or correlation violation."""


class ApplicationInvalid(Exception):
    """Decoded result handled by the step failure action."""


class UnsupportedSchema(Exception):
    """The stdlib evaluator cannot faithfully interpret a schema."""


def pairs(items):
    value = {}
    for key, member in items:
        if key in value:
            raise Invalid("duplicate member")
        value[key] = member
    return value


def scalars(value):
    if isinstance(value, str) and any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise Invalid("invalid Unicode scalar")
    if isinstance(value, list):
        for member in value:
            scalars(member)
    if isinstance(value, dict):
        for key, member in value.items():
            scalars(key)
            scalars(member)


def reject_constant(_value):
    raise Invalid("non-finite number")


def loads(raw, maximum):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not raw or len(raw) > maximum or raw.endswith(b"\r"):
        raise Invalid("invalid line")
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
    except (Invalid, UnicodeError, ValueError) as error:
        raise Invalid("invalid JSON") from error
    if not isinstance(value, dict):
        raise Invalid("record is not an object")
    scalars(value)
    return value


def exact(value, required, optional=()):
    if not isinstance(value, dict):
        raise Invalid("object required")
    required, optional, keys = set(required), set(optional), set(value)
    if not required.issubset(keys) or not keys.issubset(required | optional):
        raise Invalid("invalid members")
    if any(value[name] is None for name in optional if name in value):
        raise Invalid("null optional member")


def unsigned(value, maximum=MAX_SAFE):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum


def positive(value, maximum=MAX_SAFE):
    return unsigned(value, maximum) and value > 0


def identifier(value):
    return (isinstance(value, str) and 0 < len(value.encode()) <= 128
            and all(0x21 <= ord(char) <= 0x7E for char in value))


def identity_identifier(value, maximum, punctuation, reserved=None):
    return (isinstance(value, str) and 0 < len(value.encode()) <= maximum
            and all(char.isascii() and (char.isalnum() or char in punctuation) for char in value)
            and value != reserved)


def code(value):
    return isinstance(value, str) and CODE.fullmatch(value) is not None


def token(value, maximum, lowercase=False):
    return (isinstance(value, str) and 0 < len(value.encode()) <= maximum
            and all(char.isascii() and (char.isalnum() or char in TCHAR) for char in value)
            and (not lowercase or value == value.lower()))


def validate_limits(value):
    names = ("max_metadata_bytes", "max_inline_body_bytes", "max_replacement_bytes",
             "max_request_line_bytes", "max_result_line_bytes")
    exact(value, names)
    if not positive(value["max_metadata_bytes"], 65536):
        raise Invalid("metadata limit")
    if not positive(value["max_inline_body_bytes"], MAX_U32):
        raise Invalid("body limit")
    if not positive(value["max_replacement_bytes"], MAX_U32):
        raise Invalid("replacement limit")
    if not positive(value["max_request_line_bytes"]) or not positive(value["max_result_line_bytes"]):
        raise Invalid("line limit")
    request = 6 * value["max_inline_body_bytes"] + value["max_metadata_bytes"] + ENVELOPE
    result = 6 * value["max_replacement_bytes"] + value["max_metadata_bytes"] + ENVELOPE
    if value["max_request_line_bytes"] != request or value["max_result_line_bytes"] != result:
        raise Invalid("line derivation")


def validate_hello(value):
    exact(value, ("type", "processing_protocol_version", "profile", "limits"))
    if value["type"] != "hello" or value["processing_protocol_version"] != VERSION or value["profile"] != PROFILE:
        raise Invalid("startup")
    validate_limits(value["limits"])


def validate_ready(value):
    exact(value, ("type", "processing_protocol_version", "profile"))
    if value != {"type": "ready", "processing_protocol_version": VERSION, "profile": PROFILE}:
        raise Invalid("ready")


def validate_revision(value):
    exact(value, ("unit_id", "number", "revision_token"))
    if not identifier(value["unit_id"]) or not unsigned(value["number"]):
        raise Invalid("revision")
    if not isinstance(value["revision_token"], str) or not REVISION_TOKEN.fullmatch(value["revision_token"]):
        raise Invalid("revision token")


def validate_identity(value):
    if not isinstance(value, dict):
        raise Invalid("identity")
    if value.get("state") in ("anonymous", "disabled"):
        exact(value, ("state",))
        return
    if value.get("state") != "authenticated":
        raise Invalid("identity")
    exact(value, ("state", "principal", "groups"))
    principal = value["principal"]
    exact(principal, ("authority", "id", "kind"))
    if not identity_identifier(principal["authority"], 128, "._-"):
        raise Invalid("authority")
    if not identity_identifier(principal["id"], 256, "._-@+", "anonymous"):
        raise Invalid("principal")
    if principal["kind"] not in ("user", "service_account", "system"):
        raise Invalid("principal kind")
    groups = value["groups"]
    if not isinstance(groups, list) or len(groups) > MAX_LIST:
        raise Invalid("groups")
    previous = None
    for group in groups:
        exact(group, ("authority", "id"))
        if group["authority"] != principal["authority"]:
            raise Invalid("group authority")
        if not identity_identifier(group["authority"], 128, "._-"):
            raise Invalid("group authority")
        if not identity_identifier(group["id"], 128, "._-", "anonymous"):
            raise Invalid("group id")
        current = (group["authority"], group["id"])
        if previous is not None and previous >= current:
            raise Invalid("group order")
        previous = current


def validate_headers(value):
    if not isinstance(value, list) or len(value) > MAX_LIST:
        raise Invalid("headers")
    for header in value:
        if not isinstance(header, list) or len(header) != 2:
            raise Invalid("header pair")
        name, member = header
        if not token(name, 256, lowercase=True):
            raise Invalid("header name")
        if not isinstance(member, str) or len(member.encode()) > 16384:
            raise Invalid("header value")
        if any(char != "\t" and not 0x20 <= ord(char) <= 0x7E for char in member):
            raise Invalid("header value")


def validate_http_facts(payload):
    if not token(payload["method"], 32):
        raise Invalid("method")
    url = payload["url"]
    if not isinstance(url, str) or not 0 < len(url.encode()) <= 32768:
        raise Invalid("url")
    if any(not 0x21 <= ord(char) <= 0x7E for char in url):
        raise Invalid("url")
    if payload["http_version"] not in HTTP_VERSIONS:
        raise Invalid("HTTP version")
    validate_headers(payload["headers"])


def validate_allowed(value, event, limits):
    if event == "access.request.context":
        exact(value, ("flows", "outputs", "finalization", "coverage", "metadata_only_unit"))
    elif event == "http.request.unit":
        exact(value, ("flows", "outputs", "finalization", "coverage"), ("replacement",))
    else:
        raise Invalid("event")
    flows = value["flows"]
    if (not isinstance(flows, list) or not flows or len(flows) > MAX_LIST
            or any(flow not in REQUEST_FLOWS for flow in flows)
            or any(flow in flows[:index] for index, flow in enumerate(flows))):
        raise Invalid("flows")
    if value["outputs"] != [] or value["finalization"] != "none":
        raise Invalid("unsupported grant")
    if event == "access.request.context":
        if value["metadata_only_unit"] is not True or value["coverage"] != "forbidden":
            raise Invalid("metadata grant")
    else:
        if value["coverage"] not in ("required", "optional", "forbidden"):
            raise Invalid("coverage grant")
        if "replacement" in value:
            grant = value["replacement"]
            exact(grant, ("target", "representation", "max_bytes"))
            if (grant["target"] != "content" or grant["representation"] != "canonical_identity"
                    or not positive(grant["max_bytes"])
                    or grant["max_bytes"] > limits["max_replacement_bytes"]):
                raise Invalid("replacement grant")


def validate_request(value, limits):
    required = ("type", "processing_protocol_version", "operation_id", "event", "stage",
                "rule_id", "identity", "execution_context", "remaining_budget_ms", "payload", "allowed")
    exact(value, required, ("current_revision",))
    if value["type"] != "invoke" or value["processing_protocol_version"] != VERSION:
        raise Invalid("invoke")
    if not identifier(value["operation_id"]) or not identifier(value["rule_id"]):
        raise Invalid("invoke identifier")
    if not positive(value["remaining_budget_ms"]):
        raise Invalid("budget")
    context = value["execution_context"]
    if context is not None and (not isinstance(context, str) or not CONTEXT.fullmatch(context)):
        raise Invalid("execution context")
    validate_identity(value["identity"])
    event, payload = value["event"], value["payload"]
    validate_allowed(value["allowed"], event, limits)
    if event == "access.request.context":
        if "current_revision" in value or value["stage"] not in ("connect_request", "ordinary_http", "held_stream_head"):
            raise Invalid("metadata envelope")
        exact(payload, ("kind", "method", "url", "http_version", "headers", "body_availability"), ("upgrade",))
        if payload["kind"] != "access_context" or payload["body_availability"] != "omitted":
            raise Invalid("metadata payload")
        validate_http_facts(payload)
        if "upgrade" in payload:
            exact(payload["upgrade"], ("protocol",))
            if not token(payload["upgrade"]["protocol"], 64, lowercase=True):
                raise Invalid("upgrade")
    elif event == "http.request.unit":
        if "current_revision" not in value or value["stage"] != "ordinary_http":
            raise Invalid("HTTP envelope")
        validate_revision(value["current_revision"])
        exact(payload, ("kind", "method", "url", "http_version", "headers", "trailers", "content"))
        if payload["kind"] != "http_request":
            raise Invalid("HTTP payload")
        validate_http_facts(payload)
        validate_headers(payload["trailers"])
        content = payload["content"]
        exact(content, ("media_type", "representation", "completeness", "text"),
              ("content_codings", "payload_profile"))
        media = content["media_type"]
        if not isinstance(media, str) or len(media.encode()) > 255 or media.count("/") != 1:
            raise Invalid("media type")
        left, right = media.split("/", 1)
        if not token(left, 64, True) or not token(right, 64, True):
            raise Invalid("media type")
        if content["representation"] != "canonical_identity" or content["completeness"] != "complete":
            raise Invalid("content facts")
        if not isinstance(content["text"], str) or len(content["text"].encode()) > limits["max_inline_body_bytes"]:
            raise Invalid("body limit")
        if "content_codings" in content:
            codings = content["content_codings"]
            if not isinstance(codings, list) or len(codings) > MAX_LIST or any(item != "identity" for item in codings):
                raise Invalid("content coding")
        if "payload_profile" in content and not identifier(content["payload_profile"]):
            raise Invalid("payload profile")
    else:
        raise Invalid("event")
    if encoded_metadata_len(value) > limits["max_metadata_bytes"] + ENVELOPE:
        raise Invalid("metadata limit")


def validate_result(value, limits):
    outcome = value.get("outcome") if isinstance(value, dict) else None
    common = ("type", "processing_protocol_version", "operation_id", "outcome")
    if outcome == "effects":
        exact(value, common + ("flow", "outputs"),
              ("basis_revision", "replacement", "coverage", "reason_code"))
        if value["flow"] not in FLOWS or not isinstance(value["outputs"], list) or len(value["outputs"]) > MAX_LIST:
            raise Invalid("effects")
        for output in value["outputs"]:
            exact(output, ("slot", "attachment"))
            if not identifier(output["slot"]) or not identifier(output["attachment"]):
                raise Invalid("output")
        if "replacement" in value:
            replacement = value["replacement"]
            exact(replacement, ("target", "representation", "text"))
            if replacement["target"] != "content" or replacement["representation"] not in REPRESENTATIONS:
                raise Invalid("replacement")
            if not isinstance(replacement["text"], str):
                raise Invalid("replacement text")
        if "coverage" in value:
            coverage = value["coverage"]
            exact(coverage, ("status",), ("profile",))
            if coverage["status"] not in COVERAGE:
                raise Invalid("coverage")
            if "profile" in coverage and not identifier(coverage["profile"]):
                raise Invalid("coverage profile")
        if "reason_code" in value and not code(value["reason_code"]):
            raise Invalid("reason code")
    elif outcome == "failure":
        exact(value, common + ("error",), ("basis_revision",))
        exact(value["error"], ("code", "retryable"))
        if not code(value["error"]["code"]) or not isinstance(value["error"]["retryable"], bool):
            raise Invalid("failure")
    else:
        raise Invalid("outcome")
    if value["type"] != "result" or value["processing_protocol_version"] != VERSION:
        raise Invalid("result envelope")
    if not identifier(value["operation_id"]):
        raise Invalid("operation identifier")
    if "basis_revision" in value:
        validate_revision(value["basis_revision"])
    if encoded_metadata_len(value) > limits["max_metadata_bytes"] + ENVELOPE:
        raise Invalid("metadata limit")


def validate_application(value, pending, limits):
    if value["operation_id"] != pending["operation_id"]:
        raise Invalid("wrong operation")
    if value.get("basis_revision") != pending.get("current_revision"):
        raise ApplicationInvalid("revision")
    if value["outcome"] == "failure":
        return
    allowed = pending["allowed"]
    if value["flow"] not in allowed["flows"] or value["flow"] == "synthesize":
        raise ApplicationInvalid("flow")
    if value["flow"] == "deny" and ("replacement" in value or value["outputs"]):
        raise ApplicationInvalid("deny effects")
    if value["outputs"]:
        raise ApplicationInvalid("outputs")
    replacement = value.get("replacement")
    grant = allowed.get("replacement")
    if replacement is not None:
        if grant is None or replacement["target"] != grant["target"] or replacement["representation"] != grant["representation"]:
            raise ApplicationInvalid("replacement grant")
        if len(replacement["text"].encode()) > min(grant["max_bytes"], limits["max_replacement_bytes"]):
            raise ApplicationInvalid("replacement limit")
    coverage = value.get("coverage")
    if allowed["coverage"] == "required" and coverage is None:
        raise ApplicationInvalid("missing coverage")
    if allowed["coverage"] == "forbidden" and coverage is not None:
        raise ApplicationInvalid("forbidden coverage")
    if "current_revision" not in pending and coverage is not None:
        raise ApplicationInvalid("metadata coverage")


def encoded_metadata_len(value):
    projection = dict(value)
    if value.get("type") == "invoke" and value.get("payload", {}).get("kind") == "http_request":
        projection["payload"] = dict(value["payload"])
        projection["payload"]["content"] = dict(value["payload"]["content"])
        projection["payload"]["content"]["text"] = ""
    elif value.get("type") == "result" and isinstance(value.get("replacement"), dict):
        projection["replacement"] = dict(value["replacement"])
        projection["replacement"]["text"] = ""
    return len(json.dumps(projection, ensure_ascii=False, separators=(",", ":")).encode())


def materialize(value):
    if isinstance(value, str):
        return value.encode()
    if "hex" in value:
        return bytes.fromhex(value["hex"])
    return (value.get("prefix", "").encode() + value["repeat"].encode() * value["count"]
            + value.get("suffix", "").encode())


def record_for_case(case):
    if "record" in case:
        return case["record"]
    raw = materialize(case["line"])
    return loads(raw, len(raw))


def frame_records(wire, maximum):
    pending, records = bytearray(), []
    for byte in wire:
        if byte == 0x0A:
            if not pending or pending.endswith(b"\r"):
                raise Invalid("delimiter")
            records.append(bytes(pending))
            pending.clear()
        else:
            pending.append(byte)
            if len(pending) > maximum:
                raise Invalid("line too long")
    if pending:
        raise Invalid("unterminated")
    return records


def json_equal(left, right):
    return type(left) is type(right) and left == right


SCHEMA_KEYWORDS = frozenset({
    "$defs", "$id", "$ref", "$schema", "additionalProperties", "const", "enum",
    "items", "maximum", "maxItems", "maxLength", "minimum", "minItems",
    "minLength", "oneOf", "pattern", "prefixItems", "properties", "required",
    "type", "uniqueItems",
})


def schema_location(location, member):
    escaped = member.replace("~", "~0").replace("/", "~1")
    return f"{location}/{escaped}"


def check_schema_support(schema, root=None, location="#"):
    """Reject schema constructs the deliberately small evaluator does not support."""
    root = schema if root is None else root
    if not isinstance(schema, dict):
        raise UnsupportedSchema(f"{location}: schema must be an object")
    unsupported = set(schema) - SCHEMA_KEYWORDS
    if unsupported:
        names = ", ".join(sorted(unsupported))
        raise UnsupportedSchema(f"{location}: unsupported schema keyword(s): {names}")
    if "$ref" in schema:
        reference = schema["$ref"]
        if not isinstance(reference, str) or not reference.startswith("#/"):
            raise UnsupportedSchema(f"{location}/$ref: only local JSON Pointer references are supported")
        resolve(root, reference)
    for keyword in ("$defs", "properties"):
        children = schema.get(keyword, {})
        if not isinstance(children, dict):
            raise UnsupportedSchema(f"{location}/{keyword}: object required")
        for name, child in children.items():
            check_schema_support(child, root, schema_location(f"{location}/{keyword}", name))
    branches = schema.get("oneOf", [])
    if not isinstance(branches, list):
        raise UnsupportedSchema(f"{location}/oneOf: array required")
    for index, branch in enumerate(branches):
        check_schema_support(branch, root, f"{location}/oneOf/{index}")
    prefix = schema.get("prefixItems", [])
    if not isinstance(prefix, list):
        raise UnsupportedSchema(f"{location}/prefixItems: array required")
    for index, child in enumerate(prefix):
        check_schema_support(child, root, f"{location}/prefixItems/{index}")
    items = schema.get("items")
    if items is not None and items is not False:
        check_schema_support(items, root, f"{location}/items")
    additional = schema.get("additionalProperties")
    if additional is not None and not isinstance(additional, bool):
        raise UnsupportedSchema(
            f"{location}/additionalProperties: only boolean values are supported"
        )


def schema_type(value, expected):
    return {"object": lambda: isinstance(value, dict), "array": lambda: isinstance(value, list),
            "string": lambda: isinstance(value, str),
            "integer": lambda: isinstance(value, int) and not isinstance(value, bool),
            "boolean": lambda: isinstance(value, bool), "null": lambda: value is None}[expected]()


def resolve(root, pointer):
    if not pointer.startswith("#/"):
        raise UnsupportedSchema("only local JSON Pointer references are supported")
    value = root
    try:
        for part in pointer[2:].split("/"):
            value = value[part.replace("~1", "/").replace("~0", "~")]
    except (KeyError, TypeError) as error:
        raise UnsupportedSchema(f"unresolved local schema reference: {pointer}") from error
    if not isinstance(value, dict):
        raise UnsupportedSchema(f"schema reference does not resolve to an object: {pointer}")
    return value


def validate_schema(value, schema, root=None):
    if root is None:
        check_schema_support(schema)
        root = schema
    if "$ref" in schema:
        validate_schema(value, resolve(root, schema["$ref"]), root)
    if "oneOf" in schema:
        matches = 0
        for branch in schema["oneOf"]:
            try:
                validate_schema(value, branch, root)
                matches += 1
            except Invalid:
                pass
        if matches != 1:
            raise Invalid("schema oneOf")
    if "const" in schema and not json_equal(value, schema["const"]):
        raise Invalid("schema const")
    if "enum" in schema and not any(json_equal(value, item) for item in schema["enum"]):
        raise Invalid("schema enum")
    if "type" in schema:
        expected = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(schema_type(value, item) for item in expected):
            raise Invalid("schema type")
    if isinstance(value, dict):
        if not set(schema.get("required", [])).issubset(value):
            raise Invalid("schema required")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False and not set(value).issubset(properties):
            raise Invalid("schema properties")
        for name, member in value.items():
            if name in properties:
                validate_schema(member, properties[name], root)
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", MAX_SAFE):
            raise Invalid("schema item count")
        if schema.get("uniqueItems") and any(item in value[:index] for index, item in enumerate(value)):
            raise Invalid("schema uniqueness")
        prefix = schema.get("prefixItems", [])
        for index, child in enumerate(prefix):
            if index < len(value):
                validate_schema(value[index], child, root)
        items = schema.get("items")
        if items is False and len(value) > len(prefix):
            raise Invalid("schema trailing items")
        if isinstance(items, dict):
            for member in value[len(prefix):]:
                validate_schema(member, items, root)
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", MAX_SAFE):
            raise Invalid("schema string length")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise Invalid("schema pattern")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            raise Invalid("schema number")


def self_test_schema_support():
    """Exercise detection at the root, in nested schemas, and for external refs."""
    supported = {
        "$defs": {"word": {"type": "string", "minLength": 1}},
        "type": "object",
        "properties": {"name": {"$ref": "#/$defs/word"}},
        "additionalProperties": False,
    }
    validate_schema({"name": "supported"}, supported)
    rejected = (
        ({"format": "uri"}, "unsupported schema keyword"),
        ({"properties": {"name": {"allOf": [{"type": "string"}]}}},
         "unsupported schema keyword"),
        ({"$ref": "other.schema.json#/$defs/word"},
         "only local JSON Pointer references are supported"),
    )
    for schema, expected in rejected:
        try:
            validate_schema(None, schema)
        except UnsupportedSchema as error:
            if expected not in str(error):
                raise AssertionError(f"unexpected schema support error: {error}") from error
        else:
            raise AssertionError(f"unsupported schema was accepted: {schema}")


def classify(case, corpus, records):
    limits = case.get("limits", corpus["limits"])
    validate_limits(limits)
    kind = case["kind"]
    if kind == "framing":
        frame_records(materialize(case["wire"]), case.get("maximum", limits["max_request_line_bytes"]))
        return "valid"
    raw = materialize(case["line"]) if "line" in case else json.dumps(
        case["record"], ensure_ascii=False, separators=(",", ":")).encode()
    maximum = 65536 if kind in ("hello", "ready") else limits[
        "max_request_line_bytes" if kind == "request" else "max_result_line_bytes"]
    value = loads(raw, maximum)
    if kind == "hello":
        validate_hello(value)
    elif kind == "ready":
        validate_ready(value)
    elif kind == "request":
        validate_request(value, limits)
    elif kind == "result":
        validate_result(value, limits)
        if "pending" in case:
            pending = records[case["pending"]]
            validate_request(pending, limits)
            validate_application(value, pending, limits)
    else:
        raise Invalid("kind")
    return "valid"


def check_corpus(path):
    path = Path(path)
    with path.open("r", encoding="utf-8") as stream:
        corpus = json.load(stream, object_pairs_hook=pairs, parse_constant=reject_constant)
    validate_limits(corpus["limits"])
    records = {case["name"]: case["record"] for case in corpus["cases"]
               if case["kind"] == "request" and "record" in case}
    schemas = {kind: json.loads((path.parent / "schemas" / f"{kind}.schema.json").read_text())
               for kind in ("hello", "ready", "request", "result")}
    for schema in schemas.values():
        check_schema_support(schema)
    for case in corpus["cases"]:
        try:
            observed = classify(case, corpus, records)
        except ApplicationInvalid:
            observed = "application_invalid"
        except (Invalid, UnicodeError, ValueError):
            observed = "codec_invalid"
        if observed != case["expected"]:
            raise SystemExit(f"corpus mismatch: {case['name']}: expected {case['expected']}, observed {observed}")
        if "schema_expected" in case:
            schema_valid = True
            try:
                validate_schema(record_for_case(case), schemas[case["kind"]])
            except Invalid:
                schema_valid = False
            if schema_valid != (case["schema_expected"] == "valid"):
                raise SystemExit("schema mismatch: " + case["name"])


def serve():
    first = sys.stdin.buffer.readline(65537)
    if not first.endswith(b"\n") or first.endswith(b"\r\n"):
        raise Invalid("startup line")
    hello = loads(first[:-1], 65536)
    validate_hello(hello)
    limits = hello["limits"]
    print(json.dumps({"type": "ready", "processing_protocol_version": VERSION,
                      "profile": PROFILE}, separators=(",", ":")), flush=True)
    while True:
        raw = sys.stdin.buffer.readline(limits["max_request_line_bytes"] + 2)
        if not raw:
            return  # EOF at a record boundary is graceful stop.
        if not raw.endswith(b"\n") or raw.endswith(b"\r\n") or len(raw) - 1 > limits["max_request_line_bytes"]:
            raise Invalid("request line")
        request = loads(raw[:-1], limits["max_request_line_bytes"])
        validate_request(request, limits)
        result = {"type": "result", "processing_protocol_version": VERSION,
                  "operation_id": request["operation_id"], "outcome": "effects",
                  "flow": "continue", "outputs": []}
        if "current_revision" in request:
            result["basis_revision"] = request["current_revision"]
        if request["allowed"]["coverage"] == "required":
            result["coverage"] = {"status": "complete"}
            profile = request["payload"]["content"].get("payload_profile")
            if profile is not None:
                result["coverage"]["profile"] = profile
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")), flush=True)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-corpus")
    mode.add_argument("--self-test-schema", action="store_true")
    arguments = parser.parse_args()
    if arguments.check_corpus:
        check_corpus(arguments.check_corpus)
    elif arguments.self_test_schema:
        self_test_schema_support()
    else:
        serve()


if __name__ == "__main__":
    try:
        main()
    except (Invalid, UnicodeError, ValueError):
        raise SystemExit(3)
