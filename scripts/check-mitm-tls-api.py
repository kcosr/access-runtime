#!/usr/bin/env python3
"""Check the public, runtime-neutral inbound MITM TLS API boundary."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path


PACKAGE = "http-access-mitm"
PREFIX = "http_access_mitm::"
TYPE_KINDS = {
    "ActivatedStaticTlsIdentity": "struct",
    "MitmTransport": "trait",
    "MitmTlsSession": "struct",
    "StaticTlsIdentity": "struct",
    "StaticTlsIdentityId": "struct",
    "StaticTlsAcceptor": "struct",
    "MitmTlsAcceptor": "struct",
    "MitmTlsSniFailure": "struct",
    "MitmTlsSniFailurePhase": "enum",
    "PreparedConnectTlsAcceptor": "struct",
    "MitmTlsError": "enum",
}
TYPE_STEMS = tuple(TYPE_KINDS)
CLONE_FORBIDDEN = {
    "MitmTlsSession",
    "StaticTlsIdentity",
    "StaticTlsAcceptor",
    "MitmTlsAcceptor",
    "PreparedConnectTlsAcceptor",
}

POLL_FLUSH = (
    "pub fn {type}::poll_flush(core::pin::Pin<&mut Self>, "
    "&mut core::task::wake::Context<'_>) -> "
    "core::task::poll::Poll<core::io::error::Result<()>>"
)
POLL_READ = (
    "pub fn {type}::poll_read(core::pin::Pin<&mut Self>, "
    "&mut core::task::wake::Context<'_>, &mut [u8]) -> "
    "core::task::poll::Poll<core::io::error::Result<usize>>"
)
POLL_SHUTDOWN = (
    "pub fn {type}::poll_shutdown(core::pin::Pin<&mut Self>, "
    "&mut core::task::wake::Context<'_>) -> "
    "core::task::poll::Poll<core::io::error::Result<()>>"
)
POLL_WRITE = (
    "pub fn {type}::poll_write(core::pin::Pin<&mut Self>, "
    "&mut core::task::wake::Context<'_>, &[u8]) -> "
    "core::task::poll::Poll<core::io::error::Result<usize>>"
)


def poll_methods(type_name: str) -> set[str]:
    qualified = PREFIX + type_name
    return {
        signature.format(type=qualified)
        for signature in (POLL_FLUSH, POLL_READ, POLL_SHUTDOWN, POLL_WRITE)
    }


EXPECTED_METHODS = {
    "ActivatedStaticTlsIdentity": {
        "pub const fn http_access_mitm::ActivatedStaticTlsIdentity::id(&self) -> "
        "&http_access_mitm::StaticTlsIdentityId",
    },
    "MitmTransport": poll_methods("MitmTransport"),
    "MitmTlsSession": poll_methods("MitmTlsSession")
    | {
        "pub const fn http_access_mitm::MitmTlsSession::protocol(&self) -> "
        "http_access_types::plan::HttpProtocol",
        "pub const fn http_access_mitm::MitmTlsSession::sni(&self) -> "
        "core::option::Option<&http_access_types::CanonicalHost>",
        "pub const fn http_access_mitm::MitmTlsSession::static_identity_id(&self) -> "
        "core::option::Option<&http_access_mitm::StaticTlsIdentityId>",
    },
    "StaticTlsIdentity": {
        "pub fn http_access_mitm::StaticTlsIdentity::activate(self) -> "
        "core::result::Result<http_access_mitm::ActivatedStaticTlsIdentity, "
        "http_access_mitm::MitmTlsError>",
        "pub fn http_access_mitm::StaticTlsIdentity::from_files("
        "http_access_mitm::StaticTlsIdentityId, http_access_mitm::TrustedIdentityFiles) -> "
        "core::result::Result<Self, http_access_mitm::MitmTlsError>",
        "pub const fn http_access_mitm::StaticTlsIdentity::id(&self) -> "
        "&http_access_mitm::StaticTlsIdentityId",
    },
    "StaticTlsIdentityId": {
        "pub fn http_access_mitm::StaticTlsIdentityId::as_str(&self) -> &str",
        "pub fn http_access_mitm::StaticTlsIdentityId::new("
        "impl core::convert::Into<alloc::string::String>) -> "
        "core::result::Result<Self, http_access_types::identity::ContractError>",
    },
    "StaticTlsAcceptor": {
        "pub async fn http_access_mitm::StaticTlsAcceptor::accept(&self, "
        "alloc::boxed::Box<dyn http_access_mitm::MitmTransport>, "
        "std::time::Instant) -> core::result::Result<"
        "http_access_mitm::MitmTlsSession, http_access_mitm::MitmTlsError>",
        "pub fn http_access_mitm::StaticTlsAcceptor::new("
        "http_access_mitm::ActivatedStaticTlsIdentity, alloc::vec::Vec<"
        "http_access_mitm::ActivatedStaticTlsIdentity>, alloc::vec::Vec<("
        "http_access_types::CanonicalHost, http_access_mitm::StaticTlsIdentityId)>, "
        "http_access_types::plan::HttpProtocolSet) -> "
        "core::result::Result<Self, http_access_mitm::MitmTlsError>",
        "pub const fn http_access_mitm::StaticTlsAcceptor::protocols(&self) -> "
        "&http_access_types::plan::HttpProtocolSet",
    },
    "MitmTlsAcceptor": {
        "pub async fn http_access_mitm::MitmTlsAcceptor::accept_sni(&self, "
        "alloc::boxed::Box<dyn http_access_mitm::MitmTransport>, "
        "std::time::Instant) -> core::result::Result<"
        "http_access_mitm::MitmTlsSession, http_access_mitm::MitmTlsSniFailure>",
        "pub const fn http_access_mitm::MitmTlsAcceptor::new("
        "alloc::sync::Arc<http_access_mitm::MitmIdentityManager>, "
        "http_access_types::plan::HttpProtocolSet) -> Self",
        "pub async fn http_access_mitm::MitmTlsAcceptor::prepare_connect(&self, "
        "&http_access_url::authority::CanonicalConnectTarget, "
        "std::time::Instant) -> core::result::Result<"
        "http_access_mitm::PreparedConnectTlsAcceptor, "
        "http_access_mitm::MitmTlsError>",
        "pub const fn http_access_mitm::MitmTlsAcceptor::protocols(&self) -> "
        "&http_access_types::plan::HttpProtocolSet",
    },
    "PreparedConnectTlsAcceptor": {
        "pub async fn http_access_mitm::PreparedConnectTlsAcceptor::accept(self, "
        "alloc::boxed::Box<dyn http_access_mitm::MitmTransport>) -> "
        "core::result::Result<http_access_mitm::MitmTlsSession, "
        "http_access_mitm::MitmTlsError>",
    },
    "MitmTlsError": set(),
    "MitmTlsSniFailure": {
        "pub const fn http_access_mitm::MitmTlsSniFailure::error(&self) -> "
        "http_access_mitm::MitmTlsError",
        "pub const fn http_access_mitm::MitmTlsSniFailure::phase(&self) -> "
        "http_access_mitm::MitmTlsSniFailurePhase",
        "pub const fn http_access_mitm::MitmTlsSniFailure::server_name(&self) -> "
        "core::option::Option<&http_access_types::CanonicalHost>",
    },
    "MitmTlsSniFailurePhase": set(),
}

DECLARATION_RE = re.compile(
    r"^(?:#\[[^]]+\]\s+)*pub\s+(struct|trait|enum|type)\s+"
    r"http_access_mitm::([A-Za-z_][A-Za-z0-9_]*)(?=$|\s|\(|:(?!:))"
)
METHOD_RE = re.compile(
    r"^pub\s+(?:(?:async|const|unsafe)\s+)*fn\s+"
    r"http_access_mitm::([A-Za-z_][A-Za-z0-9_]*)::"
)
FORBIDDEN_RE = re.compile(
    r"(?:\b(?:hyper|tokio|rustls|pem)(?:::|\b)|"
    r"(?:^|[^A-Za-z0-9_])http::|"
    r"\b(?:std|core)::(?:path|fs|net|os)::|"
    r"\b(?:Path|PathBuf|File|OwnedFd|BorrowedFd|RawFd|AsFd|"
    r"Socket|TcpStream|UnixStream|Descriptor|PrivateKey|Certificate|"
    r"RawStream|RawTransport)\b|"
    r"(?:private_key|raw_stream|raw_transport)|"
    r"\b(?:acl_proxy|aw_gateway|agent_access_broker|product)(?:::|\b))",
    re.IGNORECASE,
)
VERSIONED_RE = re.compile(
    r"(?:" + "|".join(map(re.escape, TYPE_STEMS)) + r")(?:V[0-9]+|Version[0-9]+)\b",
    re.IGNORECASE,
)


def package_section(lines: list[str]) -> list[str]:
    header = f"[{PACKAGE}]"
    try:
        start = lines.index(header) + 1
    except ValueError:
        raise ValueError(f"missing [{PACKAGE}] section") from None

    end = len(lines)
    for index in range(start, len(lines)):
        if lines[index].startswith("[") and lines[index].endswith("]"):
            end = index
            break
    return lines[start:end]


def is_tls_owned_name(name: str) -> bool:
    return "tls" in name.casefold() or any(name.startswith(stem) for stem in TYPE_STEMS)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    baseline = Path(os.environ.get("MITM_TLS_API_BASELINE", root / "public-api.txt"))
    try:
        lines = baseline.read_text(encoding="utf-8").splitlines()
        section = package_section(lines)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"C03 MITM TLS public API check failed: {error}", file=sys.stderr)
        return 1

    declarations: dict[str, list[tuple[str, str]]] = {
        name: [] for name in TYPE_KINDS
    }
    methods: dict[str, set[str]] = {name: set() for name in TYPE_KINDS}
    owned_lines: list[str] = []
    failures: list[str] = []
    active: tuple[str, str] | None = None

    for line in section:
        declaration = DECLARATION_RE.match(line)
        if declaration:
            kind, name = declaration.groups()
            active = None
            if is_tls_owned_name(name):
                owned_lines.append(line)
                if name not in TYPE_KINDS:
                    failures.append(f"unexpected versioned or aliased TLS type: {name}")
                else:
                    declarations[name].append((kind, line))
                    if kind == "trait":
                        active = ("trait", name)
                    else:
                        active = ("declaration", name)
            continue

        inherent = re.fullmatch(
            r"impl http_access_mitm::([A-Za-z_][A-Za-z0-9_]*)", line
        )
        if inherent:
            name = inherent.group(1)
            active = None
            if is_tls_owned_name(name):
                owned_lines.append(line)
                if name in TYPE_KINDS:
                    active = ("inherent", name)
            continue

        if line.startswith("impl ") or line.startswith("impl<"):
            active = None
            direct_target = re.search(
                r"\sfor\s+http_access_mitm::([A-Za-z_][A-Za-z0-9_]*)"
                r"(?:\s+where\b|$)",
                line,
            )
            if direct_target and is_tls_owned_name(direct_target.group(1)):
                owned_lines.append(line)
                if (
                    direct_target.group(1) in CLONE_FORBIDDEN
                    and re.match(r"impl core::clone::Clone for ", line)
                ):
                    failures.append(
                        f"Clone API is forbidden for {direct_target.group(1)}"
                    )
                if re.match(
                    r"impl (?:core::ops::Deref(?:Mut)?|"
                    r"core::convert::As(?:Ref|Mut)<|"
                    r"core::borrow::Borrow(?:Mut)?<)",
                    line,
                ):
                    failures.append(
                        f"raw extraction trait is forbidden for "
                        f"{direct_target.group(1)}: {line}"
                    )
            continue

        method = METHOD_RE.match(line)
        if (
            method
            and active
            and active[0] in {"trait", "inherent"}
            and method.group(1) == active[1]
        ):
            methods[active[1]].add(line)
            owned_lines.append(line)
            continue

        if active and line.startswith("pub "):
            owned_lines.append(line)

    for line in section:
        if VERSIONED_RE.search(line) and any(stem in line for stem in TYPE_STEMS):
            failures.append(f"versioned TLS API name is forbidden: {line}")

    for name, expected_kind in TYPE_KINDS.items():
        found = declarations[name]
        if len(found) != 1:
            failures.append(
                f"expected exactly one public {expected_kind} declaration for {name}; "
                f"found {len(found)}"
            )
        elif found[0][0] != expected_kind:
            failures.append(
                f"{name} must be a public {expected_kind}, not {found[0][0]}"
            )

        missing = EXPECTED_METHODS[name] - methods[name]
        unexpected = methods[name] - EXPECTED_METHODS[name]
        for signature in sorted(missing):
            failures.append(f"missing required {name} API: {signature}")
        for signature in sorted(unexpected):
            failures.append(f"unexpected {name} API: {signature}")

    for line in owned_lines:
        forbidden = FORBIDDEN_RE.search(line)
        if forbidden:
            failures.append(
                f"TLS API exposes forbidden concrete detail {forbidden.group(0)!r}: {line}"
            )

    if failures:
        for failure in dict.fromkeys(failures):
            print(f"C03 MITM TLS public API violation: {failure}", file=sys.stderr)
        return 1

    type_count = len(TYPE_KINDS)
    method_count = sum(len(methods) for methods in EXPECTED_METHODS.values())
    print(
        "C03 MITM TLS public API boundary passed "
        f"({type_count} versionless types, {method_count} exact methods)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
