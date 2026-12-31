#!/usr/bin/env python3
"""Independent structural check of the access-processor-protocol fixtures.

Frames are decoded with the framing v2 reference decoder that pins
``fixtures/access-rpc-session``; metadata bodies must be well-formed JSON
objects without duplicate keys whose ``type`` names the expected message.
Vector files must follow the documented corpus layout. Semantic validation of
every vector is performed by the Rust crate tests; this script keeps the
language-neutral artifacts internally consistent.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
MESSAGES = (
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
)
ERROR_CLASSES = {
    "metadata_too_large", "invalid_json", "duplicate_key", "unknown_field", "missing_field",
    "unknown_discriminant", "invalid_value", "wrong_message_type", "unsupported_version",
    "invalid_identifier", "invalid_code", "invalid_header", "invalid_checked_value",
    "limit_exceeded", "duplicate_entry", "invalid_limits", "invalid_binding", "feature_mismatch",
    "invalid_negotiation", "limit_not_covered", "contract_mismatch", "invalid_invocation",
    "payload_event_mismatch", "invalid_stage", "invalid_view", "unknown_binding",
    "capability_elevation", "invalid_attachment", "attachment_length_mismatch",
    "attachment_limit_exceeded", "invalid_result", "identity_mismatch", "stale_revision",
    "wrong_result_class", "invalid_prepared", "invalid_coverage", "invalid_synthetic",
    "invalid_text", "invalid_finalization", "encoding_failed",
}


def load_session_decoder():
    path = ROOT.parent / "access-rpc-session" / "reference_decode.py"
    spec = importlib.util.spec_from_file_location("session_reference_decode", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reject_duplicates(pairs):
    seen = set()
    result = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen.add(key)
        result[key] = value
    return result


def strict_json(text: str):
    return json.loads(text, object_pairs_hook=reject_duplicates)


def check_frames(session) -> list[str]:
    fixture = strict_json((ROOT / "frames" / "vectors.json").read_text(encoding="utf-8"))
    failures = []
    if fixture["framing_version"] != session.FRAMING_VERSION or fixture["header_len"] != session.HEADER.size:
        failures.append("frames: framing header mismatch")
    kinds = set()
    for vector in fixture["vectors"]:
        name = vector["name"]
        try:
            decoded = session.decode_frame(bytes.fromhex(vector["hex"]), vector["expected_lane"], fixture["limits"])
        except session.DecodeError as error:
            failures.append(f"frames/{name}: {error}")
            continue
        expected = {
            "lane": vector["expected_lane"],
            "kind": vector["expected_kind"],
            "correlation_hex": vector["expected_correlation_hex"],
            "metadata_hex": vector["expected_metadata_hex"],
            "attachments_hex": vector["expected_attachments_hex"],
        }
        if decoded != expected:
            failures.append(f"frames/{name}: decoded {decoded} != {expected}")
            continue
        try:
            metadata = strict_json(bytes.fromhex(decoded["metadata_hex"]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as error:
            failures.append(f"frames/{name}: metadata is not strict JSON ({error})")
            continue
        if metadata.get("type") != vector["message"] or vector["message"] not in MESSAGES:
            failures.append(f"frames/{name}: metadata type does not name {vector['message']}")
        if vector["message"] in ("invoke", "result"):
            declared = sum(descriptor["length"] for descriptor in metadata.get("attachments", []))
            if declared * 2 != len(decoded["attachments_hex"]):
                failures.append(f"frames/{name}: descriptors do not consume the raw region exactly")
        kinds.add(decoded["kind"])
    for required in ("hello", "invoke", "result", "finalize", "cancel", "shutdown"):
        if required not in kinds:
            failures.append(f"frames: missing frame vector for {required}")
    for case in fixture["correlation_cases"] + fixture["sequence_cases"]:
        if not case.get("name"):
            failures.append("frames: unnamed case")
    return failures


def check_vectors() -> list[str]:
    failures = []
    counts: dict[tuple[str, str], int] = {}
    for message_dir in sorted(path for group in ("vectors", "applicability") for path in (ROOT / group).iterdir()):
        message = message_dir.name
        if message not in MESSAGES:
            failures.append(f"vectors/{message}: unknown message directory")
            continue
        for path in sorted(message_dir.glob("*.json")):
            relative = path.relative_to(ROOT)
            try:
                doc = strict_json(path.read_text(encoding="utf-8"))
            except ValueError as error:
                failures.append(f"{relative}: {error}")
                continue
            if doc.get("message") != message or doc.get("name") != path.stem:
                failures.append(f"{relative}: message/name do not match the file location")
            if ("metadata" in doc) == ("metadata_text" in doc):
                failures.append(f"{relative}: exactly one of metadata and metadata_text is required")
            expected = doc.get("expected")
            if expected == "valid":
                if "expected_error" in doc:
                    failures.append(f"{relative}: valid vectors carry no expected_error")
                if doc.get("metadata", {}).get("type") != message:
                    failures.append(f"{relative}: valid metadata type must be {message}")
            elif expected == "invalid":
                if doc.get("expected_error") not in ERROR_CLASSES:
                    failures.append(f"{relative}: unknown expected_error {doc.get('expected_error')!r}")
            else:
                failures.append(f"{relative}: expected must be valid or invalid")
            attachments_hex = doc.get("attachments_hex")
            if attachments_hex is not None:
                try:
                    bytes.fromhex(attachments_hex)
                except ValueError:
                    failures.append(f"{relative}: attachments_hex is not hex")
            counts[(message, expected)] = counts.get((message, expected), 0) + 1
    for message in MESSAGES:
        for expected in ("valid", "invalid"):
            if counts.get((message, expected), 0) == 0:
                failures.append(f"vectors/{message}: needs at least one {expected} vector")
    return failures


def check_schemas() -> list[str]:
    failures = []
    for message in MESSAGES + ("common",):
        path = ROOT / "schemas" / f"{message}.schema.json"
        if not path.exists():
            failures.append(f"schemas: missing {path.name}")
            continue
        schema = strict_json(path.read_text(encoding="utf-8"))
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            failures.append(f"schemas/{path.name}: not draft 2020-12")
        failures.extend(f"schemas/{path.name}: open object at {pointer}" for pointer in open_objects(schema, "#"))
    return failures


def open_objects(node, pointer: str, conditional_fragment: bool = False):
    if isinstance(node, dict):
        if (
            not conditional_fragment
            and (node.get("type") == "object" or "properties" in node)
            and node.get("additionalProperties") is not False
        ):
            yield pointer
        for key, value in node.items():
            yield from open_objects(
                value,
                f"{pointer}/{key}",
                conditional_fragment or key in ("if", "then", "else"),
            )
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from open_objects(value, f"{pointer}/{index}", conditional_fragment)


def main() -> int:
    session = load_session_decoder()
    failures = check_frames(session) + check_vectors() + check_schemas()
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        return 1
    vector_count = sum(1 for group in ("vectors", "applicability") for _ in (ROOT / group).rglob("*.json"))
    print(f"access-processor-protocol fixtures passed ({vector_count} vectors, schemas, frames)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
