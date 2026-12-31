#!/usr/bin/env python3
"""Audit the narrowly reviewed TLS activation public APIs."""

from __future__ import annotations

import json
import pathlib
import re
import sys


ACCESS_FLOW_SECTION = "[access-flow-tls]"
TRUST_SECTION = "[access-tls-trust]"
PRIVATE_CERTIFICATE_TYPE = re.compile(
    r"(?<![A-Za-z0-9_])(?:rustls_webpki|webpki|x509_cert)::"
)
FORBIDDEN_TRUST_TYPE = re.compile(
    r"\b(?:RootCertStore|ServerCertVerifier|WebPkiServerVerifier|"
    r"CertificateDer)\b|"
    r"(?<![A-Za-z0-9_])(?:rustls_webpki|webpki|x509_cert)::"
)
EXPECTED_TRUST_ACTIVATION = (
    "pub fn access_tls_trust::PreparedTlsClientTrust::"
    "install_into_rustls_builder(&self, "
    "rustls::builder::ConfigBuilder<"
    "rustls::client::client_conn::ClientConfig, "
    "rustls::builder::WantsVerifier>) -> "
    "core::result::Result<rustls::builder::ConfigBuilder<"
    "rustls::client::client_conn::ClientConfig, "
    "rustls::client::builder::WantsClientCert>, "
    "access_tls_trust::TlsTrustLoadError>"
)
EXPECTED_RUSTLS_PATHS = {
    ("rustls", "builder", "ConfigBuilder"),
    ("rustls", "builder", "WantsVerifier"),
    ("rustls", "client", "builder", "WantsClientCert"),
    ("rustls", "client", "client_conn", "ClientConfig"),
}


def fail(message: str) -> None:
    print(f"private activation public API violation: {message}", file=sys.stderr)
    raise SystemExit(1)


if len(sys.argv) != 5:
    fail(
        "usage: check-private-activation-public-api.py "
        "GENERATED_API REVIEWED_BASELINE ACCESS_FLOW_RUSTDOC_JSON "
        "TRUST_RUSTDOC_JSON"
    )


def api_section(
    path: pathlib.Path,
    heading: str,
    description: str,
    *,
    required: bool = True,
) -> list[str] | None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        fail(f"cannot read {description}: {error}")
    try:
        start = lines.index(heading) + 1
    except ValueError:
        if required:
            fail(f"{description} lacks {heading}")
        return None
    end = next(
        (
            index
            for index in range(start, len(lines))
            if lines[index].startswith("[") and lines[index].endswith("]")
        ),
        len(lines),
    )
    return lines[start:end]


def load_rustdoc(path: pathlib.Path, description: str) -> dict[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {description}: {error}")
    if not isinstance(document, dict):
        fail(f"{description} is not a JSON object")
    return document


def rustdoc_parts(
    document: dict[str, object], description: str
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    external = document.get("external_crates")
    paths = document.get("paths")
    index = document.get("index")
    if not isinstance(external, dict) or not isinstance(paths, dict) or not isinstance(
        index, dict
    ):
        fail(f"{description} lacks external_crates, paths, or index")
    return external, paths, index


def referenced_ids(value: object) -> set[str]:
    references: set[str] = set()
    if isinstance(value, dict):
        item_id = value.get("id")
        if isinstance(item_id, int | str):
            references.add(str(item_id))
        for child in value.values():
            references.update(referenced_ids(child))
    elif isinstance(value, list):
        for child in value:
            references.update(referenced_ids(child))
    return references


generated_path = pathlib.Path(sys.argv[1])
baseline_path = pathlib.Path(sys.argv[2])
access_flow_generated = api_section(
    generated_path, ACCESS_FLOW_SECTION, "generated API"
)
access_flow_baseline = api_section(
    baseline_path, ACCESS_FLOW_SECTION, "reviewed baseline"
)
trust_generated = api_section(generated_path, TRUST_SECTION, "generated API")
trust_baseline = api_section(
    baseline_path, TRUST_SECTION, "reviewed baseline", required=False
)
assert access_flow_generated is not None
assert access_flow_baseline is not None
assert trust_generated is not None

access_flow_rustdoc = load_rustdoc(
    pathlib.Path(sys.argv[3]), "Access Flow TLS rustdoc JSON"
)
access_flow_external, access_flow_paths, access_flow_index = rustdoc_parts(
    access_flow_rustdoc, "Access Flow TLS rustdoc JSON"
)
forbidden_names = {"rustls_webpki", "webpki", "x509_cert"}
forbidden_crate_ids = {
    str(crate_id)
    for crate_id, crate in access_flow_external.items()
    if isinstance(crate, dict) and crate.get("name") in forbidden_names
}
forbidden_item_ids = {
    str(item_id)
    for item_id, path in access_flow_paths.items()
    if isinstance(path, dict) and str(path.get("crate_id")) in forbidden_crate_ids
}
if referenced_ids(access_flow_index) & forbidden_item_ids:
    fail("access-flow-tls rustdoc JSON references a private certificate activation type")
for line in access_flow_generated:
    if PRIVATE_CERTIFICATE_TYPE.search(line):
        fail("access-flow-tls exposes a private certificate activation type")
if access_flow_generated != access_flow_baseline:
    fail("access-flow-tls semantic public API differs from the reviewed baseline")

rustls_lines = [line for line in trust_generated if "rustls::" in line]
if rustls_lines != [EXPECTED_TRUST_ACTIVATION]:
    fail(
        "access-tls-trust must expose exactly the reviewed Rustls builder "
        "typestate transition"
    )
for line in trust_generated:
    if FORBIDDEN_TRUST_TYPE.search(line):
        fail("access-tls-trust exposes a raw root or verifier implementation type")
if trust_baseline is not None and trust_generated != trust_baseline:
    fail("access-tls-trust semantic public API differs from the reviewed baseline")

trust_rustdoc = load_rustdoc(pathlib.Path(sys.argv[4]), "TLS trust rustdoc JSON")
trust_external, trust_paths, trust_index = rustdoc_parts(
    trust_rustdoc, "TLS trust rustdoc JSON"
)
crate_names = {
    str(crate_id): crate.get("name")
    for crate_id, crate in trust_external.items()
    if isinstance(crate, dict)
}
external_paths: dict[str, tuple[str, ...]] = {}
for item_id, path in trust_paths.items():
    if not isinstance(path, dict):
        continue
    crate_name = crate_names.get(str(path.get("crate_id")))
    path_parts = path.get("path")
    if isinstance(crate_name, str) and isinstance(path_parts, list) and all(
        isinstance(part, str) for part in path_parts
    ):
        external_paths[str(item_id)] = (crate_name, *path_parts[1:])

for item in trust_index.values():
    if not isinstance(item, dict) or item.get("visibility") != "public":
        continue
    references = {
        external_paths[item_id]
        for item_id in referenced_ids(item.get("inner"))
        if item_id in external_paths
    }
    forbidden = {
        path
        for path in references
        if path[0] in {"rustls_webpki", "webpki", "x509_cert"}
        or any(
            part
            in {
                "RootCertStore",
                "ServerCertVerifier",
                "WebPkiServerVerifier",
                "CertificateDer",
            }
            for part in path
        )
    }
    if forbidden:
        fail("access-tls-trust rustdoc JSON exposes a raw root or verifier type")
    rustls_references = {path for path in references if path[0] == "rustls"}
    if not rustls_references:
        continue
    if (
        item.get("name") != "install_into_rustls_builder"
        or rustls_references != EXPECTED_RUSTLS_PATHS
    ):
        fail(
            "access-tls-trust rustdoc JSON exposes an unreviewed Rustls "
            "activation surface"
        )

print("private TLS activation public API check passed")
