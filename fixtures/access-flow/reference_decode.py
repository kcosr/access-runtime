#!/usr/bin/env python3
"""Independent AW Access Flow version-one and version-two fixture decoder."""

from __future__ import annotations

import ipaddress
import json
import pathlib
import re
import struct
import sys
from typing import Any


HEADER = struct.Struct("!4sBBBBH4sH")
EXECUTION_CONTEXT = re.compile(rb"[a-z][a-z0-9_-]{0,63}")
TCHAR = frozenset(
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)


class DecodeError(ValueError):
    """A fixed fixture-decoding failure."""


def decode_preface(wire: bytes, allowed_ports: set[int]) -> dict[str, Any]:
    if len(wire) < HEADER.size:
        raise DecodeError("early_eof")
    magic, version, flow_kind, family, presentation, port, packed, length = HEADER.unpack_from(wire)
    if magic != b"AWAF":
        raise DecodeError("invalid_magic")
    if version not in {1, 2}:
        raise DecodeError("unsupported_version")
    if flow_kind != 1:
        raise DecodeError("unsupported_flow_kind")
    if family != 1:
        raise DecodeError("unsupported_address_family")
    if presentation not in {0, 1, 2}:
        raise DecodeError("unsupported_presentation")
    if presentation in {0, 1} and length != 0:
        raise DecodeError("invalid_presentation_length")
    if presentation == 2 and not 32 <= length <= 4096:
        raise DecodeError("invalid_presentation_length")

    context_length = 0
    payload_offset = HEADER.size
    if version == 2:
        if len(wire) < HEADER.size + 1:
            raise DecodeError("early_eof")
        context_length = wire[HEADER.size]
        payload_offset += 1
        if context_length > 64:
            raise DecodeError("invalid_execution_context")

    expected_length = payload_offset + length + context_length
    if len(wire) < expected_length:
        raise DecodeError("early_eof")
    if len(wire) > expected_length:
        raise DecodeError("trailing_data")

    if port == 0:
        raise DecodeError("zero_port")

    address = ipaddress.IPv4Address(packed)
    if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        raise DecodeError("invalid_destination_address")
    if port not in allowed_ports:
        raise DecodeError("destination_port_not_allowed")

    payload = wire[payload_offset:payload_offset + length]
    if presentation == 2 and not all(byte in TCHAR for byte in payload):
        raise DecodeError("invalid_bearer_presentation")
    context_bytes = wire[payload_offset + length:]
    if context_bytes and EXECUTION_CONTEXT.fullmatch(context_bytes) is None:
        raise DecodeError("invalid_execution_context")

    return {
        "address": str(address),
        "port": port,
        "wire_version": version,
        "execution_context": context_bytes.decode("ascii") if context_bytes else None,
        "presentation": ("absent", "anonymous", "bearer")[presentation],
        "presentation_length": length,
    }


def main() -> int:
    fixture = (
        pathlib.Path(__file__).resolve().parents[2]
        / "crates/access-flow-conformance/data/vectors.json"
    )
    document = json.loads(fixture.read_text(encoding="utf-8"))
    if document.get("wire_protocol") != "AW Access Flow" or document.get("wire_versions") != [1, 2]:
        raise DecodeError("fixture metadata mismatch")
    for vector in document["vectors"]:
        actual = decode_preface(
            bytes.fromhex(vector["hex"]),
            set(vector["allowed_destination_ports"]),
        )
        if actual != vector["expected"]:
            raise DecodeError(f"vector {vector['name']} mismatch")
    for vector in document["invalid_vectors"]:
        try:
            decode_preface(
                bytes.fromhex(vector["hex"]),
                set(vector["allowed_destination_ports"]),
            )
        except DecodeError as error:
            if str(error) == vector["expected_error"]:
                continue
            raise DecodeError(
                f"invalid vector {vector['name']} returned {error}, "
                f"expected {vector['expected_error']}"
            ) from None
        raise DecodeError(f"invalid vector {vector['name']} was accepted")
    print(
        "AWAF reference decoder passed "
        f"({len(document['vectors'])} valid, {len(document['invalid_vectors'])} invalid vectors)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DecodeError, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f"AWAF fixture failure: {error}", file=sys.stderr)
        raise SystemExit(1) from None
