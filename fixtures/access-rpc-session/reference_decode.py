#!/usr/bin/env python3
"""Independent reference decoder for access-rpc-session framing v2 vectors.

This decoder is deliberately written from the frame-kind matrix in the crate
documentation rather than from the Rust implementation, so the shared JSON
fixture pins both implementations byte for byte.
"""

from __future__ import annotations

import json
import pathlib
import struct
import sys


HEADER = struct.Struct("!4sBBBBQII")
MAGIC = b"ARPS"
FRAMING_VERSION = 2
KINDS = {
    1: "hello",
    2: "hello_ack",
    3: "invoke",
    4: "result",
    5: "cancel",
    6: "shutdown",
    7: "ping",
    8: "pong",
    9: "finalize",
    10: "finalize_ack",
    11: "shutdown_ack",
    12: "protocol_error",
}
LANES = {1: "authorize", 2: "observe"}
CORRELATED = {"invoke", "result", "cancel", "finalize", "finalize_ack"}
BODY_FREE = {"ping", "pong"}
ATTACHMENTS_ALLOWED = {"invoke", "result"}


class DecodeError(ValueError):
    """A fixed fixture-decoding failure."""


def decode_frame(wire: bytes, expected_lane: str, limits: dict[str, int]) -> dict[str, object]:
    if len(wire) < HEADER.size:
        raise DecodeError("early_eof")
    magic, version, kind_byte, lane_byte, flags, correlation, metadata_len, attachment_len = (
        HEADER.unpack_from(wire)
    )
    if magic != MAGIC:
        raise DecodeError("wrong_magic")
    if version != FRAMING_VERSION:
        raise DecodeError("wrong_version")
    kind = KINDS.get(kind_byte)
    if kind is None:
        raise DecodeError("unknown_frame_kind")
    lane = LANES.get(lane_byte)
    if lane is None:
        raise DecodeError("unknown_lane")
    if flags != 0:
        raise DecodeError("unsupported_flags")
    if (correlation != 0) != (kind in CORRELATED):
        raise DecodeError("invalid_correlation")
    if kind in BODY_FREE:
        if metadata_len != 0:
            raise DecodeError("invalid_body_shape")
    elif metadata_len == 0:
        raise DecodeError("invalid_body_shape")
    if kind not in ATTACHMENTS_ALLOWED and attachment_len != 0:
        raise DecodeError("invalid_body_shape")
    if kind in ATTACHMENTS_ALLOWED:
        if metadata_len > limits["metadata_bytes"]:
            raise DecodeError("metadata_too_large")
    elif metadata_len > limits["control_metadata_bytes"]:
        raise DecodeError("control_frame_too_large")
    if attachment_len > limits["attachment_bytes"]:
        raise DecodeError("attachments_too_large")
    body_len = metadata_len + attachment_len
    if body_len > 0xFFFFFFFF:
        raise DecodeError("length_overflow")
    if body_len > limits["frame_body_bytes"]:
        raise DecodeError("frame_too_large")
    if lane != expected_lane:
        raise DecodeError("wrong_lane")
    end = HEADER.size + body_len
    if len(wire) < end:
        raise DecodeError("early_eof")
    if len(wire) > end:
        raise DecodeError("trailing_bytes")
    metadata = wire[HEADER.size : HEADER.size + metadata_len]
    attachments = wire[HEADER.size + metadata_len : end]
    return {
        "lane": lane,
        "kind": kind,
        "correlation_hex": "%016x" % correlation,
        "metadata_hex": metadata.hex(),
        "attachments_hex": attachments.hex(),
    }


def main() -> int:
    fixture_path = pathlib.Path(__file__).with_name("vectors.json")
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    if fixture["fixture_protocol"] != MAGIC.decode("ascii"):
        print("fixture protocol mismatch", file=sys.stderr)
        return 1
    if fixture["framing_version"] != FRAMING_VERSION:
        print("fixture framing version mismatch", file=sys.stderr)
        return 1
    if fixture["header_len"] != HEADER.size:
        print("fixture header length mismatch", file=sys.stderr)
        return 1
    limits = fixture["limits"]
    failed = False
    seen_kinds: set[str] = set()
    for vector in fixture["vectors"]:
        try:
            decoded = decode_frame(bytes.fromhex(vector["hex"]), vector["expected_lane"], limits)
        except DecodeError as error:
            print(f"{vector['name']}: unexpected error {error}", file=sys.stderr)
            failed = True
            continue
        expected = {
            "lane": vector["expected_lane"],
            "kind": vector["expected_kind"],
            "correlation_hex": vector["expected_correlation_hex"],
            "metadata_hex": vector["expected_metadata_hex"],
            "attachments_hex": vector["expected_attachments_hex"],
        }
        if decoded != expected:
            print(f"{vector['name']}: decoded {decoded} != {expected}", file=sys.stderr)
            failed = True
        seen_kinds.add(decoded["kind"])
    if seen_kinds != set(KINDS.values()):
        print(f"valid vectors miss kinds: {set(KINDS.values()) - seen_kinds}", file=sys.stderr)
        failed = True
    for vector in fixture["invalid_vectors"]:
        try:
            decode_frame(
                bytes.fromhex(vector["hex"]),
                vector["expected_lane"],
                vector.get("limits", limits),
            )
        except DecodeError as error:
            if str(error) != vector["expected_error"]:
                print(
                    f"{vector['name']}: expected {vector['expected_error']} got {error}",
                    file=sys.stderr,
                )
                failed = True
        else:
            print(f"{vector['name']}: decoded unexpectedly", file=sys.stderr)
            failed = True
    if failed:
        return 1
    print(
        f"access-rpc-session framing v2 fixtures passed "
        f"({len(fixture['vectors'])} valid, {len(fixture['invalid_vectors'])} invalid)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
