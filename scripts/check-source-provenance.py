#!/usr/bin/env python3

from __future__ import annotations

import argparse
from pathlib import Path
import re


REQUIRED_BLOCKS = {
    "Managed MITM and inbound TLS": (
        "- Source repository: `acl-proxy`",
        "- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`",
        "`src/certs/mod.rs`",
        "`src/tls_identity.rs`",
        "`src/activation/assets.rs`",
        "- Destination: `crates/http-access-mitm/src/`",
        "- License: MIT",
        "- Phase: P11",
    ),
    "Upgrade runtime and WebSocket relay": (
        "- Source repository: `acl-proxy`",
        "- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`",
        "`src/upgrade/runtime.rs`",
        "`src/upgrade/mod.rs`",
        "`src/proxy/upgrade_relay.rs`",
        "`crates/http-access-runtime/src/upgrade_runtime.rs`",
        "`crates/http-access-runtime/src/upgrade_relay.rs`",
        "`crates/http-access-runtime/src/http_upgrade.rs`",
        "- License: MIT",
        "- Phase: P11",
    ),
    "Listener, serving, and concrete HTTP ownership": (
        "- Source repository: `acl-proxy`",
        "- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`",
        "`src/proxy/ingress.rs`",
        "`src/http1/ingress.rs`",
        "`src/proxy/authority.rs`",
        "`src/proxy/facts.rs`",
        "`src/proxy/headers.rs`",
        "`src/proxy/raw_h2_conformance.rs`",
        "`src/tls_identity.rs`",
        "`src/activation/listeners.rs`",
        "`crates/http-access-runtime/src/listener.rs`",
        "`http_serving.rs`",
        "`http_upgrade.rs`",
        "`connection_transport.rs`",
        "`standalone_boundary.rs`",
        "`standalone_body.rs`",
        "`concrete_http/`",
        "`http1/ingress.rs`",
        "- License: MIT",
        "- Phase: P11",
    ),
    "Product-neutral ordered ACL contract": (
        "- Classification: independently authored",
        "- Implementation commit: `4ff84f17a0a9c2e89f6973f99fc62ba8c0362f88`",
        "- Product behavior oracle repository: `acl-proxy`",
        "- Product behavior oracle commit: `71ac9467e4653c0f7c1ac12f2b001c82d1a2c41e`",
        "`src/policy/snapshot.rs`",
        "`src/config/compiler.rs`",
        "- Destination: `crates/http-access-policy-acl/`",
        "- License: MIT",
        "- Phase: P05 contract implementation; P08 sole-owner cutover",
    ),
    "Product-neutral credential material contract": (
        "- Classification: independently authored",
        "- Implementation commit: `7f79dbce0f35d0dc00f3a8bda5b26c3f8139a4a6`",
        "- Product behavior oracle repository: `acl-proxy`",
        "- Product behavior oracle commit: `a0d728ad5df27979aa096113579343f354adb880`",
        "`src/credentials.rs`",
        "`src/runtime/generation.rs`",
        "`src/standalone.rs`",
        "`src/standalone_provider_result.rs`",
        "`src/authorization/protocol.rs`",
        "`src/authorization/snapshot.rs`",
        "- Destination: `crates/credential-core/`",
        "- License: MIT",
        "- Phase: P09",
    ),
    "Shared TLS client trust": (
        "- Source: independently authored in this repository",
        "`crates/access-tls-trust/`",
        "`crates/access-tls-trust/platform-windows/`",
        "Rustls 0.23.46",
        "Rustls Native Certs 0.8.3",
        "Rustix",
        "PEM RFC 7468 1.0.0",
        "Windows Sys 0.61.2",
        "- License: MIT",
        "- Phase: shared TLS client trust T01",
    ),
}

EXPECTED_COVERAGE = {
    "access-async-contracts": "independently authored Access Flow foundation",
    "access-execution-context": "independently authored Access Flow foundation",
    "access-flow": "independently authored Access Flow foundation",
    "access-flow-conformance": "independently authored Access Flow foundation",
    "access-flow-relay": "independently authored Access Flow foundation",
    "access-flow-tls": "independently authored Access Flow foundation",
    "access-flow-unix": "independently authored Access Flow foundation",
    "access-identity": "independently authored Access Flow foundation",
    "access-processor-conformance": "independently authored product-neutral processor exercisers",
    "access-processor-protocol": "independently authored product-neutral processor contract",
    "access-processor-sdk": "independently authored product-neutral processor foundation",
    "access-rpc-framing": "independently authored Access Flow foundation",
    "access-rpc-session": "independently authored product-neutral receiver foundation",
    "access-tls-trust": "independently authored product-neutral contract",
    "access-tls-trust/platform-windows": "independently authored private platform helper",
    "credential-core": "independently authored product-neutral contract",
    "http-access-conformance": "moved and normalized conformance inputs",
    "http-access-mitm": "moved and redesigned product behavior",
    "http-access-policy-acl": "independently authored product-neutral contract",
    "http-access-redaction": "moved and redesigned product behavior",
    "http-access-runtime": "mixed moved behavior and independently authored contracts",
    "http-access-types": "independently authored product-neutral contracts",
    "http-access-url": "moved and redesigned product behavior",
}


def fail(message: str) -> None:
    raise SystemExit(f"source provenance check failed: {message}")


def section(text: str, level: int, title: str) -> str:
    marker = f"{'#' * level} {title}"
    matches = list(re.finditer(rf"(?m)^{re.escape(marker)}$", text))
    if len(matches) != 1:
        fail(f"expected one {marker!r} section")
    start = matches[0].end()
    following = re.search(rf"(?m)^#{{1,{level}}} ", text[start:])
    end = start + following.start() if following else len(text)
    return text[start:end]


def check(root: Path) -> None:
    path = root / "PROVENANCE.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        fail(f"cannot read {path}: {error}")

    for title, markers in REQUIRED_BLOCKS.items():
        block = section(text, 3, title)
        for marker in markers:
            if block.count(marker) != 1:
                fail(f"{title!r} must contain exactly one {marker!r}")

    coverage = section(text, 2, "Shared Crate Origin Coverage")
    entries = re.findall(r"(?m)^- `crates/([^`]+)`: (.+)$", coverage)
    if len(entries) != len(dict(entries)):
        fail("shared crate origin coverage contains a duplicate entry")
    if dict(entries) != EXPECTED_COVERAGE:
        fail("shared crate origin coverage differs from the exact accepted inventory")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    check(args.root.resolve())
    print("source provenance completeness passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
