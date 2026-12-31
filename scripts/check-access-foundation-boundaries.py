#!/usr/bin/env python3
"""Enforce the reviewed Access Flow foundation ownership boundaries."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tomllib


ALLOWED_DEPENDENCIES = {
    "access-async-contracts": set(),
    "access-execution-context": set(),
    "access-flow": {
        "access-async-contracts",
        "access-execution-context",
        "access-identity",
        "tokio",
        "zeroize",
    },
    "access-flow-relay": {
        "access-async-contracts",
        "access-execution-context",
        "access-flow",
        "access-identity",
        "rustix",
        "tokio",
    },
    "access-flow-tls": {
        "access-async-contracts",
        "access-flow",
        "access-flow-relay",
        "access-tls-trust",
        "idna",
        "rustix",
        "rustls",
        "rustls-pki-types",
        "rustls-webpki",
        "tokio",
        "tokio-rustls",
        "x509-cert",
        "zeroize",
    },
    "access-flow-unix": {
        "access-async-contracts",
        "access-flow",
        "access-flow-relay",
        "rustix",
        "tokio",
    },
    "access-flow-conformance": {
        "access-async-contracts",
        "access-execution-context",
        "access-flow",
        "access-flow-relay",
        "access-flow-tls",
        "access-flow-unix",
        "access-identity",
        "access-tls-trust",
        "base64",
        "serde",
        "serde_json",
        "tokio",
    },
    "access-processor-conformance": {
        "access-async-contracts",
        "access-processor-protocol",
        "access-processor-sdk",
        "access-rpc-session",
        "rustix",
        "serde",
        "serde_json",
        "tokio",
        "zeroize",
    },
    "access-processor-protocol": {
        "access-execution-context",
        "access-identity",
        "serde",
        "serde_json",
        "zeroize",
    },
    "access-processor-sdk": {
        "access-async-contracts",
        "access-processor-protocol",
        "access-rpc-session",
        "tokio",
        "zeroize",
    },
    "access-rpc-framing": {
        "access-async-contracts",
        "tokio",
        "zeroize",
    },
    "access-rpc-session": {
        "tokio",
        "zeroize",
    },
    "access-tls-trust": {
        "access-async-contracts",
        "access-tls-trust-windows",
        "pem-rfc7468",
        "rustix",
        "rustls",
        "rustls-native-certs",
        "serde",
        "sha2",
        "thiserror",
    },
    "access-tls-trust-windows": {
        "windows-sys",
    },
}
ALLOWED_DEV_DEPENDENCIES = {
    "access-async-contracts": set(),
    "access-execution-context": set(),
    "access-flow": {"access-identity", "tokio"},
    "access-flow-relay": {"access-flow-unix", "tokio"},
    "access-flow-tls": {
        "access-identity",
        "access-tls-trust",
        "base64",
        "serde_json",
        "tokio",
    },
    "access-flow-unix": {"access-identity", "rustix", "tokio"},
    "access-flow-conformance": set(),
    "access-processor-conformance": {"tokio"},
    "access-processor-protocol": {"access-rpc-session"},
    "access-processor-sdk": {"serde_json", "tokio"},
    "access-rpc-framing": {"tokio"},
    "access-rpc-session": set(),
    "access-tls-trust": {
        "base64",
        "p256",
        "serde_json",
        "sha2",
        "tempfile",
        "x509-cert",
    },
    "access-tls-trust-windows": set(),
}
ALLOWED_BUILD_DEPENDENCIES = {crate: set() for crate in ALLOWED_DEPENDENCIES}
CRATE_PATHS = {
    "access-tls-trust-windows": pathlib.Path("access-tls-trust/platform-windows"),
}
REMOTE_SURFACE = re.compile(
    r"\b(?:RemoteAccessFlow|TlsAccessFlow|TlsTcp|TlsConnector|TlsAcceptor|"
    r"ClientConfig|ServerConfig|client_auth|tls_tcp|remote_endpoint|"
    r"remote_transport|server_name|service_discovery|failover|AWRPC|"
    r"x509_cert|webpki)\b"
)
REMOTE_SURFACE_ALLOWLIST = {
    "access-flow": {"RemoteAccessFlow"},
    "access-flow-tls": {
        "RemoteAccessFlow",
        "TlsAccessFlow",
        "TlsTcp",
        "TlsConnector",
        "TlsAcceptor",
        "remote_endpoint",
        "remote_transport",
        "server_name",
    },
    "access-flow-conformance": {
        "TlsAccessFlow",
        "TlsTcp",
        "TlsConnector",
        "TlsAcceptor",
        "remote_endpoint",
        "remote_transport",
        "server_name",
    },
}
PRIVATE_REMOTE_SURFACE_ALLOWLIST = {
    "access-flow-tls": {
        "src/adapter.rs": {
            "ClientConfig",
            "ServerConfig",
            "webpki",
            "x509_cert",
        },
        "src/adapter/tests.rs": {
            "ClientConfig",
            "ServerConfig",
            "webpki",
            "x509_cert",
        },
        "tests/trust_modes.rs": {
            "ServerConfig",
        },
    },
    "access-tls-trust": {
        "src/verifier.rs": {
            "ClientConfig",
            "server_name",
            "webpki",
            "x509_cert",
        },
        "src/tests.rs": {
            "ClientConfig",
            "server_name",
        },
    },
}
TOKIO_NET_SURFACE = re.compile(r"\btokio\s*::\s*net\s*::")
OBSOLETE_SURFACE = re.compile(
    r"\b(?:AWLF|LocalFlow|local_flow_relay|unix_local_flow|unix_proxy_v2)\b"
)
UNIX_LEAK = re.compile(
    r"\b(?:UnixStream|UnixListener|UnixChannelPeer|UnixAccessFlow|"
    r"NormalizedUnixSocketPath)\b|std::os::unix|tokio::net::unix"
)
SEMANTIC_CRATES = ("access-execution-context", "access-identity", "credential-core")
SEMANTIC_ALLOWED_DEPENDENCIES = {
    "access-execution-context": set(),
    "access-identity": {
        "access-async-contracts",
        "hmac",
        "rand",
        "sha2",
        "subtle",
        "zeroize",
    },
    "credential-core": {
        "base64",
        "bytes",
        "http-access-types",
        "thiserror",
        "zeroize",
    },
}
SEMANTIC_ALLOWED_DEV_DEPENDENCIES = {
    "access-execution-context": set(),
    "access-identity": {"serde"},
    "credential-core": {"serde"},
}
SEMANTIC_UNIX_OR_FRAMING_LEAK = re.compile(
    r"\b(?:UnixStream|UnixListener|UnixDatagram|UnixChannelPeer|UnixPeerUid|"
    r"UnixSocketMode|NormalizedUnixSocketPath|UnixCredentialSocket|"
    r"PeerCredential|PeerUid|AccessRpc|FrameProtocol|FrameBody)\b|"
    r"\b(?:peer_uid|socket_path|AF_UNIX)\b|"
    r"std::os::unix|tokio::net::unix|access_rpc_framing"
)
SEMANTIC_CONCRETE_TRANSPORT_LEAK = re.compile(
    r"\b(?:std::path|std::os::unix|tokio::net|"
    r"std::net::(?:TcpStream|TcpListener|UdpSocket)|"
    r"reqwest|rustls|tokio_rustls|hyper|url)::|"
    r"\b(?:Path|PathBuf|TcpStream|TcpListener|UdpSocket|"
    r"UnixStream|UnixListener|UnixDatagram)\b"
)
SEMANTIC_PROVIDER_TRANSPORT_NAME = re.compile(
    r"\b(?:"
    r"(?:Unix|Remote|Http|Https|Tls|Tcp|Udp|Socket|Path|Url|Uri|Endpoint|"
    r"Transport|Frame)\w*Credential(?:Provider|Resolver)\w*|"
    r"Credential(?:Provider|Resolver)\w*(?:Unix|Remote|Http|Https|Tls|Tcp|Udp|"
    r"Socket|Path|Url|Uri|Endpoint|Transport|Frame)\w*"
    r")\b"
)
SEMANTIC_CREDENTIAL_PROVIDER_SURFACE = re.compile(r"\b\w*CredentialProvider\w*\b")
CREDENTIAL_RESOLVER_TRANSPORT_COUPLING = re.compile(
    r"\b(?:Unix|Remote|Http|Https|Tls|Tcp|Udp|Socket|Path|Url|Uri|Endpoint|"
    r"Transport|Frame|Framing|Mode|Peer|PeerUid|PeerCheck|PeerCredential|"
    r"Connection|Certificate|ClientAuth|RemoteAddress)\w*\b|"
    r"\b(?:[a-z][a-z0-9]*_)*(?:mode|socket|path|url|uri|endpoint|transport|"
    r"peer|peer_uid|peer_check|connection|framing|tls|tls_config|certificate|"
    r"client_auth|remote_address)(?:_[a-z][a-z0-9]*)*\b|"
    r"std::(?:net|path|os)::|tokio::net::|rustls::|http::Uri"
)


def dependency_table_names(dependencies: dict) -> set[str]:
    names: set[str] = set()
    for alias, specification in dependencies.items():
        if isinstance(specification, dict):
            names.add(specification.get("package", alias))
        else:
            names.add(alias)
    return names


def dependency_names(table: dict, section: str) -> set[str]:
    names = dependency_table_names(table.get(section, {}))
    for target in table.get("target", {}).values():
        names.update(dependency_table_names(target.get(section, {})))
    return names


def crate_rust_sources(crate_root: pathlib.Path) -> list[pathlib.Path]:
    """Finds crate-owned Rust sources, including Cargo auto-discovered targets."""
    return sorted(
        source
        for source in crate_root.rglob("*.rs")
        if source.relative_to(crate_root).parts[0] != "target"
    )


def mask_rust_non_code(source: str) -> str:
    """Masks Rust comments and literals while preserving offsets and newlines."""
    masked = list(source)

    def blank(start: int, end: int) -> None:
        for offset in range(start, end):
            if masked[offset] != "\n":
                masked[offset] = " "

    def token_boundary(offset: int) -> bool:
        return offset == 0 or not (
            source[offset - 1].isalnum() or source[offset - 1] == "_"
        )

    offset = 0
    while offset < len(source):
        if source.startswith("//", offset):
            end = source.find("\n", offset + 2)
            if end < 0:
                end = len(source)
            blank(offset, end)
            offset = end
            continue
        if source.startswith("/*", offset):
            depth = 1
            end = offset + 2
            while end < len(source) and depth:
                if source.startswith("/*", end):
                    depth += 1
                    end += 2
                elif source.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            blank(offset, end)
            offset = end
            continue

        raw_prefix = None
        if token_boundary(offset):
            for prefix in ("br", "cr", "r"):
                if source.startswith(prefix, offset):
                    marker = offset + len(prefix)
                    while marker < len(source) and source[marker] == "#":
                        marker += 1
                    if marker < len(source) and source[marker] == '"':
                        raw_prefix = (marker, marker - offset - len(prefix))
                        break
        if raw_prefix is not None:
            quote, hashes = raw_prefix
            terminator = '"' + ("#" * hashes)
            end = source.find(terminator, quote + 1)
            end = len(source) if end < 0 else end + len(terminator)
            blank(offset, end)
            offset = end
            continue

        string_prefix = 0
        if source[offset] == '"':
            string_prefix = 0
        elif (
            token_boundary(offset)
            and offset + 1 < len(source)
            and source[offset] in {"b", "c"}
            and source[offset + 1] == '"'
        ):
            string_prefix = 1
        else:
            string_prefix = -1
        if string_prefix >= 0:
            end = offset + string_prefix + 1
            while end < len(source):
                if source[end] == "\\":
                    end += 2
                elif source[end] == '"':
                    end += 1
                    break
                else:
                    end += 1
            blank(offset, min(end, len(source)))
            offset = min(end, len(source))
            continue

        char_prefix = 0
        if source[offset] == "'":
            char_prefix = 0
        elif (
            token_boundary(offset)
            and offset + 1 < len(source)
            and source[offset] == "b"
            and source[offset + 1] == "'"
        ):
            char_prefix = 1
        else:
            char_prefix = -1
        if char_prefix >= 0:
            quote = offset + char_prefix
            content = quote + 1
            end = content
            if content < len(source) and source[content] == "\\":
                if source.startswith("\\u{", content):
                    close = source.find("}", content + 3)
                    end = len(source) if close < 0 else close + 1
                elif source.startswith("\\x", content):
                    end = content + 4
                else:
                    end = content + 2
            elif content < len(source) and source[content] != "\n":
                end = content + 1
            if end < len(source) and source[end] == "'":
                end += 1
                blank(offset, end)
                offset = end
            else:
                # This is a lifetime or label, not a character literal.
                offset += 1
            continue
        offset += 1
    return "".join(masked)


def top_level_opening(masked: str, start: int) -> int | None:
    """Finds an item's opening brace outside header delimiters."""
    angle = 0
    parenthesis = 0
    bracket = 0
    for offset in range(start, len(masked)):
        character = masked[offset]
        if character == "<":
            angle += 1
        elif character == ">" and angle:
            angle -= 1
        elif character == "(":
            parenthesis += 1
        elif character == ")" and parenthesis:
            parenthesis -= 1
        elif character == "[":
            bracket += 1
        elif character == "]" and bracket:
            bracket -= 1
        elif character == "{" and not (angle or parenthesis or bracket):
            return offset
        elif character == ";" and not (angle or parenthesis or bracket):
            return None
    return None


def braced_rust_item(masked: str, opening: int) -> str | None:
    """Returns one lexically masked, brace-balanced Rust item."""
    depth = 0
    for offset in range(opening, len(masked)):
        character = masked[offset]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return masked[opening : offset + 1]
    return None


def impl_targets_name(header: str, name: str) -> bool:
    """Checks the exact self-type path in a lexically masked impl header."""
    body = re.sub(r"^\s*(?:unsafe\s+)?impl\b", "", header, count=1)
    body = body.lstrip()
    if body.startswith("<"):
        depth = 0
        for offset, character in enumerate(body):
            if character == "<":
                depth += 1
            elif character == ">":
                depth -= 1
                if depth == 0:
                    body = body[offset + 1 :]
                    break
        else:
            return False

    depth = 0
    top_level_words: list[tuple[str, int, int]] = []
    for token in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*|[<>()\[\]]", body):
        value = token.group(0)
        if value in {"<", "(", "["}:
            depth += 1
        elif value in {">", ")", "]"}:
            depth = max(0, depth - 1)
        elif depth == 0:
            top_level_words.append((value, token.start(), token.end()))
    where = next(
        (start for word, start, _ in top_level_words if word == "where"),
        len(body),
    )
    before_where = body[:where]
    for_words = [
        (start, end)
        for word, start, end in top_level_words
        if word == "for" and start < where
    ]
    self_type = before_where[for_words[-1][1] :] if for_words else before_where
    before_generics = self_type.split("<", 1)[0]
    identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", before_generics)
    return bool(identifiers) and identifiers[-1] == name


def credential_struct_declaration(source: str, name: str) -> str | None:
    """Extracts one exact reviewed credential struct declaration."""
    masked = mask_rust_non_code(source)
    declaration = re.search(
        rf"(?m)^[ \t]*pub\s+struct\s+{re.escape(name)}\b",
        masked,
    )
    if declaration is None:
        return None
    semicolon = masked.find(";", declaration.end())
    opening = top_level_opening(masked, declaration.end())
    if semicolon >= 0 and (opening is None or semicolon < opening):
        return masked[declaration.start() : semicolon + 1]
    if opening is None:
        return None
    item = braced_rust_item(masked, opening)
    if item is None:
        return None
    return masked[declaration.start() : opening] + item


def credential_surface_impls(source: str, name: str) -> list[str]:
    """Extracts every exact impl of one reviewed credential type."""
    masked = mask_rust_non_code(source)
    items: list[str] = []
    for implementation in re.finditer(
        r"(?m)^[ \t]*(?:unsafe[ \t]+)?impl\b",
        masked,
    ):
        opening = top_level_opening(masked, implementation.end())
        if opening is None:
            continue
        header = masked[implementation.start() : opening]
        if not impl_targets_name(header, name):
            continue
        item = braced_rust_item(masked, opening)
        if item is not None:
            items.append(header + item)
    return items


def credential_trait_item(source: str, name: str) -> str | None:
    """Extracts one reviewed credential trait declaration."""
    masked = mask_rust_non_code(source)
    declaration = re.search(
        rf"(?m)^[ \t]*pub\s+trait\s+{re.escape(name)}\b",
        masked,
    )
    if declaration is None:
        return None
    opening = top_level_opening(masked, declaration.end())
    if opening is None:
        return None
    item = braced_rust_item(masked, opening)
    if item is None:
        return None
    return masked[declaration.start() : opening] + item


def check(root: pathlib.Path) -> list[str]:
    failures: list[str] = []
    for crate, allowed in ALLOWED_DEPENDENCIES.items():
        crate_root = root / "crates" / CRATE_PATHS.get(crate, pathlib.Path(crate))
        manifest = tomllib.loads((crate_root / "Cargo.toml").read_text(encoding="utf-8"))
        direct = dependency_names(manifest, "dependencies")
        forbidden = direct - allowed
        if forbidden:
            failures.append(f"{crate} has forbidden dependencies: {sorted(forbidden)}")
        dev = dependency_names(manifest, "dev-dependencies")
        forbidden_dev = dev - ALLOWED_DEV_DEPENDENCIES[crate]
        if forbidden_dev:
            failures.append(f"{crate} has forbidden dev dependencies: {sorted(forbidden_dev)}")
        build = dependency_names(manifest, "build-dependencies")
        forbidden_build = build - ALLOWED_BUILD_DEPENDENCIES[crate]
        if forbidden_build:
            failures.append(
                f"{crate} has forbidden build dependencies: {sorted(forbidden_build)}"
            )

        for source in crate_rust_sources(crate_root):
            text = source.read_text(encoding="utf-8")
            masked = mask_rust_non_code(text)
            for declaration in re.finditer(
                r"(?m)^[ \t]*pub(?:\([^)]*\))?[ \t]+(?:async[ \t]+)?fn\b",
                masked,
            ):
                opening = top_level_opening(masked, declaration.end())
                if opening is not None and TOKIO_NET_SURFACE.search(
                    masked[declaration.start() : opening]
                ):
                    line_number = masked.count("\n", 0, declaration.start()) + 1
                    failures.append(
                        f"{source.relative_to(root)}:{line_number} exposes a Tokio network type"
                    )
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("//"):
                    continue
                remote_surfaces = {
                    match.group(0) for match in REMOTE_SURFACE.finditer(line)
                }
                allowed_remote_surfaces = set(
                    REMOTE_SURFACE_ALLOWLIST.get(crate, set())
                )
                private_allowlist = PRIVATE_REMOTE_SURFACE_ALLOWLIST.get(crate, {}).get(
                    source.relative_to(crate_root).as_posix(), set()
                )
                if not re.search(r"\bpub(?:\([^)]*\))?\b", line):
                    allowed_remote_surfaces.update(private_allowlist)
                forbidden_remote_surfaces = remote_surfaces - allowed_remote_surfaces
                if forbidden_remote_surfaces or OBSOLETE_SURFACE.search(line):
                    failures.append(
                        f"{source.relative_to(root)}:{line_number} has a forbidden surface"
                    )
                if (
                    crate
                    in {
                        "access-flow",
                        "access-flow-relay",
                        "access-processor-sdk",
                        "access-rpc-framing",
                        "access-rpc-session",
                    }
                    and UNIX_LEAK.search(line)
                ):
                    failures.append(
                        f"{source.relative_to(root)}:{line_number} leaks a Unix type"
                    )

    rpc = (root / "crates/access-rpc-framing/src/lib.rs").read_text(encoding="utf-8")
    for magic in ("AWAP", "TFRM"):
        if magic in rpc:
            failures.append(f"access-rpc-framing hardcodes application magic {magic}")

    unix = (root / "crates/access-flow-unix/src/lib.rs").read_text(encoding="utf-8")
    if re.search(r"\baccess_identity\b|\bIdentity(?:Context|Presentation|Subject)\b", unix):
        failures.append("access-flow-unix promotes workload identity into channel facts")

    for crate in SEMANTIC_CRATES:
        crate_root = root / "crates" / crate
        manifest = tomllib.loads((crate_root / "Cargo.toml").read_text(encoding="utf-8"))
        forbidden = (
            dependency_names(manifest, "dependencies")
            - SEMANTIC_ALLOWED_DEPENDENCIES[crate]
        )
        if forbidden:
            failures.append(
                f"{crate} couples semantic contracts to adapters: {sorted(forbidden)}"
            )
        forbidden_dev = (
            dependency_names(manifest, "dev-dependencies")
            - SEMANTIC_ALLOWED_DEV_DEPENDENCIES[crate]
        )
        if forbidden_dev:
            failures.append(
                f"{crate} has unreviewed semantic dev dependencies: "
                f"{sorted(forbidden_dev)}"
            )
        forbidden_build = dependency_names(manifest, "build-dependencies")
        if forbidden_build:
            failures.append(
                f"{crate} has unreviewed semantic build dependencies: "
                f"{sorted(forbidden_build)}"
            )
        for source in crate_rust_sources(crate_root):
            text = source.read_text(encoding="utf-8")
            for line_number, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("//"):
                    continue
                if (
                    SEMANTIC_UNIX_OR_FRAMING_LEAK.search(line)
                    or SEMANTIC_CONCRETE_TRANSPORT_LEAK.search(line)
                    or SEMANTIC_PROVIDER_TRANSPORT_NAME.search(line)
                    or SEMANTIC_CREDENTIAL_PROVIDER_SURFACE.search(line)
                    or REMOTE_SURFACE.search(line)
                ):
                    failures.append(
                        f"{source.relative_to(root)}:{line_number} couples a semantic "
                        "contract to a concrete provider transport"
                    )

    identity_manifest = tomllib.loads(
        (root / "crates/access-identity/Cargo.toml").read_text(encoding="utf-8")
    )
    identity_features = identity_manifest.get("features", {})
    if identity_features.get("conformance-fixtures") != []:
        failures.append(
            "access-identity conformance-fixtures must be an empty opt-in feature"
        )
    if "conformance-fixtures" in identity_features.get("default", []):
        failures.append(
            "access-identity conformance fixtures are enabled by default"
        )
    identity_context = (
        root / "crates/access-identity/src/context.rs"
    ).read_text(encoding="utf-8")
    for fixture in (
        "from_conformance_fixture",
        "authenticated_identity_context_fixture",
        "authenticated_identity_context_generation_mutation_fixture",
    ):
        declaration = identity_context.find(f"pub fn {fixture}")
        preceding = identity_context[max(0, declaration - 160) : declaration]
        if declaration < 0 or '#[cfg(feature = "conformance-fixtures")]' not in preceding:
            failures.append(
                f"access-identity conformance fixture {fixture} is available by default"
            )

    credential_program = (
        root / "crates/credential-core/src/program.rs"
    ).read_text(encoding="utf-8")
    credential_sources = [
        source.read_text(encoding="utf-8")
        for source in sorted((root / "crates/credential-core/src").rglob("*.rs"))
    ]
    for surface in ("CredentialResolutionRequest", "ResolvedCredential"):
        declaration = credential_struct_declaration(credential_program, surface)
        implementations = [
            item
            for source in credential_sources
            for item in credential_surface_impls(source, surface)
        ]
        if declaration is None or not implementations:
            failures.append(f"credential-core is missing reviewed {surface} surfaces")
        elif any(
            CREDENTIAL_RESOLVER_TRANSPORT_COUPLING.search(item)
            for item in [declaration, *implementations]
        ):
            failures.append(
                f"credential-core {surface} couples credential semantics to a provider transport"
            )
    resolver_trait = credential_trait_item(credential_program, "CredentialResolver")
    if resolver_trait is None:
        failures.append("credential-core is missing reviewed CredentialResolver surface")
    elif CREDENTIAL_RESOLVER_TRANSPORT_COUPLING.search(resolver_trait):
        failures.append(
            "credential-core CredentialResolver couples credential semantics to a provider transport"
        )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
    )
    args = parser.parse_args()
    failures = check(args.root.resolve())
    if failures:
        for failure in failures:
            print(f"access foundation boundary violation: {failure}", file=sys.stderr)
        return 1
    print("access foundation boundary check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
