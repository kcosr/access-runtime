#!/usr/bin/env python3
"""Independent parameterized access-RPC frame fixture decoder."""

from __future__ import annotations

import json
import pathlib
import struct
import sys


HEADER = struct.Struct("!4sBBI")
KINDS = {"request": 1, "response": 2}


class DecodeError(ValueError):
    """A fixed fixture-decoding failure."""


def decode_frame(
    wire: bytes,
    magic: bytes,
    version: int,
    expected_kind: int,
    max_body_bytes: int,
) -> bytes:
    if len(wire) < HEADER.size:
        raise DecodeError("early_eof")
    actual_magic, actual_version, actual_kind, length = HEADER.unpack_from(wire)
    if actual_magic != magic:
        raise DecodeError("wrong_magic")
    if actual_version != version:
        raise DecodeError("wrong_version")
    if actual_kind != expected_kind:
        raise DecodeError("wrong_kind")
    if length == 0:
        raise DecodeError("empty_body")
    if length > max_body_bytes:
        raise DecodeError("body_too_large")
    expected_length = HEADER.size + length
    if len(wire) < expected_length:
        raise DecodeError("early_eof")
    if len(wire) > expected_length:
        raise DecodeError("trailing_data")
    return wire[HEADER.size:]


def main() -> int:
    fixture = pathlib.Path(__file__).with_name("vectors.json")
    document = json.loads(fixture.read_text(encoding="utf-8"))
    magic = document.get("fixture_protocol", "").encode("ascii")
    if magic != b"TFRM" or document.get("wire_version") != 1:
        raise DecodeError("fixture metadata mismatch")
    for vector in document["vectors"]:
        body = decode_frame(
            bytes.fromhex(vector["hex"]),
            magic,
            document["wire_version"],
            KINDS[vector["expected_kind"]],
            vector["max_body_bytes"],
        )
        if body.hex() != vector["expected_body_hex"]:
            raise DecodeError(f"vector {vector['name']} mismatch")
    for vector in document["invalid_vectors"]:
        try:
            decode_frame(
                bytes.fromhex(vector["hex"]),
                magic,
                document["wire_version"],
                KINDS[vector["expected_kind"]],
                vector["max_body_bytes"],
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
        "TFRM reference decoder passed "
        f"({len(document['vectors'])} valid, {len(document['invalid_vectors'])} invalid vectors)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DecodeError, KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError) as error:
        print(f"TFRM fixture failure: {error}", file=sys.stderr)
        raise SystemExit(1) from None
