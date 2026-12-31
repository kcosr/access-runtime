#!/usr/bin/env python3
"""Independent validator for the version-two Access Flow adapter fixture."""

from __future__ import annotations

import ipaddress
import json
import pathlib
import re
import sys
from typing import Any


DURATION = re.compile(r"[1-9][0-9]*(?:ms|s)")
ROUTE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_LINUX_UNIX_PATH_BYTES = 107


class FixtureError(ValueError):
    """A fixed adapter-fixture validation failure."""


def exact_keys(value: dict[str, Any], expected: set[str], name: str) -> None:
    if set(value) != expected:
        raise FixtureError(f"{name} fields mismatch")


def checked_positive(value: Any, maximum: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= maximum:
        raise FixtureError(f"{name} is outside its checked range")
    return value


def validate_route(route: Any) -> tuple[str, str]:
    if not isinstance(route, dict):
        raise FixtureError("relay route is not an object")
    exact_keys(
        route,
        {"allowed_destination_ports", "listen", "name", "transport"},
        "relay route",
    )

    name = route["name"]
    if not isinstance(name, str) or ROUTE_NAME.fullmatch(name) is None:
        raise FixtureError("relay route name is not canonical")

    listen = route["listen"]
    if not isinstance(listen, str):
        raise FixtureError("relay listen address is not a string")
    try:
        address = ipaddress.ip_address(listen.rsplit(":", 1)[0])
        port = int(listen.rsplit(":", 1)[1])
    except (ValueError, IndexError) as error:
        raise FixtureError("relay listen address is invalid") from error
    if not isinstance(address, ipaddress.IPv4Address) or not address.is_loopback:
        raise FixtureError("relay listen address is not IPv4 loopback")
    checked_positive(port, 65535, "relay listen port")
    if listen != f"{address}:{port}":
        raise FixtureError("relay listen address is not canonical")

    ports = route["allowed_destination_ports"]
    if (
        not isinstance(ports, list)
        or not 1 <= len(ports) <= 256
        or any(
            checked_positive(value, 65535, "allowed destination port") != value
            for value in ports
        )
        or ports != sorted(set(ports))
    ):
        raise FixtureError("allowed destination ports are not canonical")

    transport = route["transport"]
    if not isinstance(transport, dict):
        raise FixtureError("relay transport is not an object")
    exact_keys(transport, {"kind", "path"}, "relay transport")
    path = transport["path"]
    if transport["kind"] != "unix" or not isinstance(path, str):
        raise FixtureError("relay transport is not the reviewed Unix adapter")
    parts = path.split("/")
    if (
        not path.startswith("/")
        or path == "/"
        or path.endswith("/")
        or any(part in {"", ".", ".."} for part in parts[1:])
        or "\0" in path
        or len(path.encode("utf-8")) > MAX_LINUX_UNIX_PATH_BYTES
    ):
        raise FixtureError("relay Unix endpoint is not canonical")
    return name, listen


def checked_duration(value: Any, maximum_ms: int, name: str) -> None:
    if not isinstance(value, str) or DURATION.fullmatch(value) is None:
        raise FixtureError(f"{name} is not canonical")
    if value.endswith("ms"):
        milliseconds = int(value[:-2])
    else:
        milliseconds = int(value[:-1]) * 1000
    if milliseconds > maximum_ms:
        raise FixtureError(f"{name} is outside its checked range")


def validate(document: Any, directory: pathlib.Path) -> None:
    if not isinstance(document, dict):
        raise FixtureError("adapter fixture is not an object")
    exact_keys(
        document,
        {"fixture_contract", "fixture_version", "awaf_vectors", "relay_plan"},
        "adapter fixture",
    )
    if (
        document["fixture_contract"] != "AW Access Flow adapter parity"
        or document["fixture_version"] != 2
    ):
        raise FixtureError("adapter fixture metadata mismatch")

    vector_reference = document["awaf_vectors"]
    if not isinstance(vector_reference, dict):
        raise FixtureError("AWAF vector reference is not an object")
    exact_keys(
        vector_reference,
        {"fixture", "wire_protocol", "wire_versions", "required_valid_vectors"},
        "AWAF vector reference",
    )
    if vector_reference != {
        "fixture": "vectors.json",
        "wire_protocol": "AW Access Flow",
        "wire_versions": [1, 2],
        "required_valid_vectors": [
            "absent",
            "anonymous",
            "bearer",
            "unicast-before-multicast",
            "reserved-after-multicast",
            "high-unicast-before-broadcast",
            "v2-absent-context",
            "v2-internal-context",
        ],
    }:
        raise FixtureError("AWAF vector reference mismatch")
    vectors = json.loads((directory / vector_reference["fixture"]).read_text(encoding="utf-8"))
    if (
        vectors.get("wire_protocol") != vector_reference["wire_protocol"]
        or vectors.get("wire_versions") != vector_reference["wire_versions"]
        or [vector.get("name") for vector in vectors.get("vectors", [])]
        != vector_reference["required_valid_vectors"]
    ):
        raise FixtureError("referenced AWAF vectors mismatch")

    plan = document["relay_plan"]
    if not isinstance(plan, dict):
        raise FixtureError("relay plan is not an object")
    exact_keys(
        plan,
        {
            "copy_buffer_bytes_per_direction",
            "drain_timeout",
            "max_connections",
            "execution_context",
            "presentation",
            "routes",
            "setup_timeout",
        },
        "relay plan",
    )
    checked_positive(
        plan["copy_buffer_bytes_per_direction"],
        1024 * 1024,
        "copy buffer",
    )
    checked_positive(plan["max_connections"], 65536, "connection limit")
    checked_duration(plan["setup_timeout"], 60_000, "setup_timeout")
    checked_duration(plan["drain_timeout"], 600_000, "drain_timeout")
    if plan["presentation"] != {"kind": "disabled"}:
        raise FixtureError("canonical adapter plan presentation mismatch")
    if plan["execution_context"] is not None:
        raise FixtureError("canonical adapter plan execution context mismatch")

    routes = plan["routes"]
    if not isinstance(routes, list) or not 1 <= len(routes) <= 16:
        raise FixtureError("relay route count is invalid")
    names: set[str] = set()
    listeners: set[str] = set()
    for route in routes:
        name, listen = validate_route(route)
        if name in names or listen in listeners:
            raise FixtureError("relay route identity is duplicated")
        names.add(name)
        listeners.add(listen)


def validate_bound_mutations(document: Any, directory: pathlib.Path) -> None:
    """Proves independent validation rejects values rejected by Rust."""
    import copy

    mutations = (
        ("setup timeout", ("setup_timeout", "61s")),
        ("drain timeout", ("drain_timeout", "601s")),
        (
            "Unix path",
            ("path", "/" + ("a" * MAX_LINUX_UNIX_PATH_BYTES)),
        ),
    )
    for name, (field, value) in mutations:
        mutation = copy.deepcopy(document)
        if field == "path":
            mutation["relay_plan"]["routes"][0]["transport"][field] = value
        else:
            mutation["relay_plan"][field] = value
        try:
            validate(mutation, directory)
        except FixtureError:
            continue
        raise FixtureError(f"{name} bound mutation was accepted")


def main() -> int:
    path = (
        pathlib.Path(__file__).resolve().parents[2]
        / "crates/access-flow-conformance/data/adapter-parity-v2.json"
    )
    document = json.loads(path.read_text(encoding="utf-8"))
    validate(document, path.parent)
    validate_bound_mutations(document, path.parent)
    print("Access Flow adapter parity fixture passed (version 2)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FixtureError, OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f"Access Flow adapter fixture failure: {error}", file=sys.stderr)
        raise SystemExit(1) from None
