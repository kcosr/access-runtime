#!/usr/bin/env python3
"""Validate the exact independent P12 consumer embedding harness."""

import argparse
from collections.abc import Iterator
import json
import os
import pathlib
import re
import stat
import sys
import tomllib


CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
EXPECTED_MEMBERS = {
    "surface": ("access-runtime-consumer-surface", {"bin": {"access-runtime-consumer-surface": pathlib.Path("src/main.rs")}}),
    "managed": ("access-runtime-consumer-managed", {"test": {"managed_embedding": pathlib.Path("tests/managed_embedding.rs"), "process_signer": pathlib.Path("tests/process_signer.rs")}}),
    "standalone": ("access-runtime-consumer-standalone", {"test": {"standalone_embedding": pathlib.Path("tests/standalone_embedding.rs")}}),
}
SHARED_PATHS = {
    "access-async-contracts": pathlib.Path("crates/access-async-contracts"),
    "access-execution-context": pathlib.Path("crates/access-execution-context"),
    "access-flow": pathlib.Path("crates/access-flow"),
    "access-flow-conformance": pathlib.Path("crates/access-flow-conformance"),
    "access-flow-relay": pathlib.Path("crates/access-flow-relay"),
    "access-flow-tls": pathlib.Path("crates/access-flow-tls"),
    "access-flow-unix": pathlib.Path("crates/access-flow-unix"),
    "access-identity": pathlib.Path("crates/access-identity"),
    "access-processor-conformance": pathlib.Path(
        "crates/access-processor-conformance"
    ),
    "access-processor-protocol": pathlib.Path("crates/access-processor-protocol"),
    "access-processor-sdk": pathlib.Path("crates/access-processor-sdk"),
    "access-rpc-framing": pathlib.Path("crates/access-rpc-framing"),
    "access-rpc-session": pathlib.Path("crates/access-rpc-session"),
    "credential-core": pathlib.Path("crates/credential-core"),
    "http-access-conformance": pathlib.Path("crates/http-access-conformance"),
    "http-access-mitm": pathlib.Path("crates/http-access-mitm"),
    "http-access-policy-acl": pathlib.Path("crates/http-access-policy-acl"),
    "http-access-redaction": pathlib.Path("crates/http-access-redaction"),
    "http-access-runtime": pathlib.Path("crates/http-access-runtime"),
    "http-access-types": pathlib.Path("crates/http-access-types"),
    "http-access-url": pathlib.Path("crates/http-access-url"),
}
INDIRECT_SHARED_PATHS = {
    "access-tls-trust-windows": pathlib.Path(
        "crates/access-tls-trust/platform-windows"
    ),
}
CONFORMANCE_SHARED_PATHS = {
    "access-tls-trust": pathlib.Path("crates/access-tls-trust"),
}
ALLOWED_PATHS = (
    SHARED_PATHS
    | CONFORMANCE_SHARED_PATHS
    | INDIRECT_SHARED_PATHS
    | {
        "h2": pathlib.Path("third_party/h2"),
        "hyper": pathlib.Path("third_party/hyper"),
    }
)
ALLOWED_DIRECT = {
    "surface": set(SHARED_PATHS)
    | {
        "base64",
        "rustls",
        "serde_json",
        "tokio",
        "tokio-rustls",
    },
    "managed": {
        "access-identity",
        "access-tls-trust",
        "base64",
        "bytes",
        "credential-core",
        "http-access-mitm",
        "http-access-runtime",
        "http-access-types",
        "http-access-url",
        "p256",
        "rustls",
        "tokio",
        "tokio-rustls",
        "x509-cert",
    },
    "standalone": {
        "access-async-contracts",
        "access-flow",
        "access-identity",
        "access-tls-trust",
        "base64",
        "credential-core",
        "http-access-mitm",
        "http-access-runtime",
        "http-access-types",
        "rustls",
        "tokio",
        "tokio-rustls",
    },
}
FORBIDDEN = re.compile(
    r"acl[-_]proxy|agent[-_]access[-_]broker|aw[-_]gateway|"
    r"AuthoringConfig|StaticProductConfig|ReloadableProductSnapshot|"
    r"workload[-_]auth|DATABASE_URL|(?:HTTP|HTTPS|ALL|NO)_PROXY|"
    r"\b(?:abi_stable|diesel|dlopen|libloading|mongodb|mysql|postgres|redb|redis|rocksdb|rusqlite|sled|sqlx)\b|"
    r"Managed(?:Network)?Connector|ManagedDialer",
    re.IGNORECASE,
)
STALE = (
    "fixtures/" + "consumer-" + "compile",
    "fixtures/" + "forwarding-" + "smoke",
    "access-runtime-" + "forwarding-" + "smoke",
    "check-" + "consumer.sh",
    "check-" + "forwarding-" + "smoke",
    "validate-" + "forwarding-" + "smoke",
    "crates/http-access-mitm/tests/" + "managed_signer_process.rs",
)
MANAGED_CASES = (
    "allow_uses_real_managed_session_and_releases_for_rebind",
    "managed_authority_latency_does_not_age_http_handshake_timeout",
    "managed_cancellation_commits_cancelled_without_origin_write",
    "managed_absolute_deadline_commits_failed_without_origin_write",
    "managed_redemption_failure_closes_origin_before_failed_terminal",
    "managed_lease_revocation_closes_origin_before_failed_terminal",
    "deny_never_accepts_origin_and_rebinds",
    "managed_started_audit_failure_precedes_resolution_and_redemption",
    "managed_durable_audit_ledger_reconciles_ambiguous_rows",
    "managed_reused_handle_is_rejected_after_tls_before_origin_write",
    "managed_absolute_lease_expiry_closes_origin_once",
)
STANDALONE_CASES = (
    "remote_access_flow_consumer_executes_request_with_non_source_binding_sentinel",
    "standalone_explicit_http_forwards",
    "standalone_connect_mitm_forwards_and_injects_secret_privately",
    "standalone_deny_precedes_dns_and_credential_resolution",
    "standalone_shutdown_joins_and_releases_listener",
    "standalone_origin_failure_after_secret_injection_is_sanitized",
)
PROCESS_CASES = ("managed_signer_process_round_trip_transfers_no_ca_private_key",)
EXCLUDED_SOURCE_DIRECTORIES = {
    pathlib.Path(".git"),
    pathlib.Path("target"),
    pathlib.Path("fixtures/consumer-harness/target"),
    pathlib.Path("third_party/h2/target"),
    pathlib.Path("third_party/hyper/target"),
}


def fail(message: str) -> None:
    print(f"P12 consumer harness violation: {message}", file=sys.stderr)
    raise SystemExit(1)


def inside(path: pathlib.Path, parent: pathlib.Path) -> bool:
    return path == parent or path.is_relative_to(parent)


def load(path: pathlib.Path) -> dict[str, object]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read {path}: {error}")


def workspace_version(repository: pathlib.Path) -> str:
    with (repository / "Cargo.toml").open("rb") as manifest:
        return tomllib.load(manifest)["workspace"]["package"]["version"]


def repository_entries(root: pathlib.Path) -> Iterator[tuple[pathlib.Path, int]]:
    def walk_error(error: OSError) -> None:
        fail(f"cannot enumerate source files in {root}: {error}")

    for directory, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=walk_error
    ):
        parent = pathlib.Path(directory)
        retained_directories = []
        for name in sorted(directories, key=os.fsencode):
            path = parent / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                yield path, mode
                continue
            relative = path.relative_to(root)
            if (
                relative in EXCLUDED_SOURCE_DIRECTORIES
                or relative.name == "__pycache__"
            ):
                continue
            retained_directories.append(name)
        directories[:] = retained_directories
        for filename in sorted(filenames, key=os.fsencode):
            path = parent / filename
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                yield path, mode


def block_after(text: str, marker: str) -> str:
    marker_at = text.find(marker)
    if marker_at < 0:
        fail(f"source-order marker is missing: {marker}")
    start = text.find("{", marker_at + len(marker))
    if start < 0:
        fail(f"source-order block is missing: {marker}")
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    fail(f"source-order block is unterminated: {marker}")


def require_block_markers(text: str, owner: str, markers: tuple[str, ...]) -> None:
    for marker in markers:
        if marker not in text:
            fail(f"{owner} non-vacuity marker is missing: {marker}")


def require_assert_eq_value(text: str, owner: str, expression: str, value: int) -> None:
    assertion = re.compile(
        rf"assert_eq!\s*\(\s*{expression}\s*,\s*{value}\s*\)",
        re.DOTALL,
    )
    if assertion.search(text) is None:
        fail(f"{owner} exact assertion is missing: {expression} == {value}")


def package_name(authored: str, spec: object) -> str:
    if isinstance(spec, dict):
        value = spec.get("package", authored)
        if not isinstance(value, str):
            fail(f"dependency {authored} has a non-string package name")
        return value
    return authored


def validate_root(repository: pathlib.Path, fixture: pathlib.Path) -> None:
    repository_root = load(repository / "Cargo.toml")
    repository_workspace = repository_root.get("workspace")
    if not isinstance(repository_workspace, dict) or repository_workspace.get("exclude") != [
        "fixtures/consumer-harness",
        "third_party/h2",
        "third_party/hyper",
    ]:
        fail("repository workspace exclusion must name only the harness, h2, and Hyper")
    root = load(fixture / "Cargo.toml")
    if set(root) != {"workspace", "patch"}:
        fail("root manifest must contain only [workspace] and the exact h2/Hyper patch")
    workspace = root["workspace"]
    if not isinstance(workspace, dict) or workspace.get("resolver") != "3":
        fail("root must be an independent resolver-3 workspace")
    if workspace.get("members") != list(EXPECTED_MEMBERS):
        fail("workspace members must be exactly surface, managed, standalone")
    if root.get("patch") != {
        "crates-io": {
            "h2": {"path": "../../third_party/h2"},
            "hyper": {"path": "../../third_party/hyper"},
        }
    }:
        fail("root must redirect only crates.io h2 and Hyper to the repository forks")


def validate_member(repository: pathlib.Path, fixture: pathlib.Path, directory: str) -> None:
    required = "=" + workspace_version(repository)
    expected_name, expected_targets = EXPECTED_MEMBERS[directory]
    member = fixture / directory
    document = load(member / "Cargo.toml")
    if "workspace" in document or "patch" in document or "replace" in document:
        fail(f"{directory} must not redefine workspace or dependency sources")
    expected_tables = {"package", "dependencies"} | set(expected_targets)
    if set(document) != expected_tables:
        fail(
            f"{directory} manifest tables must be exactly "
            f"{', '.join(sorted(expected_tables))}"
        )
    package = document.get("package")
    if not isinstance(package, dict):
        fail(f"{directory} package table is missing")
    expected_package = {
        "name": expected_name,
        "version": "0.0.0",
        "edition": "2024",
        "rust-version": "1.99",
        "publish": False,
        "autotests": False,
        "autobins": False,
    }
    for key, expected in expected_package.items():
        if package.get(key) != expected:
            fail(f"{directory} package {key} must be exactly {expected!r}")
    for kind in ("bin", "test"):
        targets = document.get(kind, [])
        expected = expected_targets.get(kind, {})
        if not isinstance(targets, list) or len(targets) != len(expected):
            fail(f"{directory} must declare exactly its required {kind} targets")
        actual = {}
        for target in targets:
            if not isinstance(target, dict) or not isinstance(target.get("name"), str) or not isinstance(target.get("path"), str):
                fail(f"{directory} has an invalid {kind} target")
            actual[target["name"]] = pathlib.Path(target["path"])
        if actual != expected:
            fail(f"{directory} {kind} targets differ from the exact contract")
        for path in expected.values():
            if not (member / path).is_file():
                fail(f"{directory} target source is missing: {path}")

    dependencies = document.get("dependencies")
    if not isinstance(dependencies, dict) or "http-access-runtime" not in dependencies:
        fail(f"{directory} must directly depend on http-access-runtime")
    if set(dependencies) != ALLOWED_DIRECT[directory]:
        fail(f"{directory} direct dependency set differs from the exact contract")
    for authored, spec in dependencies.items():
        name = package_name(authored, spec)
        if authored != name:
            fail(f"renamed dependency is forbidden: {authored}")
        if FORBIDDEN.search(name):
            fail(f"forbidden product or persistence dependency: {name}")
        if not isinstance(spec, dict):
            if not isinstance(spec, str) or not spec.startswith("="):
                fail(f"registry dependency must use an exact version: {name}")
            continue
        if "git" in spec or "registry" in spec:
            fail(f"alternate dependency source is forbidden: {name}")
        version = spec.get("version")
        if not isinstance(version, str) or not version.startswith("="):
            fail(f"dependency must use an exact version: {name}")
        path = spec.get("path")
        if name in SHARED_PATHS or name in CONFORMANCE_SHARED_PATHS:
            if not isinstance(path, str):
                fail(f"shared dependency must use its canonical sibling path: {name}")
            expected_path = (SHARED_PATHS | CONFORMANCE_SHARED_PATHS)[name]
            if (member / path).resolve() != (repository / expected_path).resolve():
                fail(f"shared dependency path is not exact: {name}")
            if version != required:
                fail(f"shared dependency version must be exactly {required}: {name}")
            if name in CONFORMANCE_SHARED_PATHS:
                if spec.get("features") != ["conformance-fixtures"]:
                    fail(
                        "consumer TLS fixture preparation must use exactly the "
                        "conformance-fixtures feature"
                    )
        elif path is not None:
            fail(f"external dependency must not use a path: {name}")
        if "dev-harness" in spec.get("features", []):
            fail(f"dev-harness feature is forbidden in {directory}")


def validate_source(repository: pathlib.Path, fixture: pathlib.Path) -> None:
    for path, mode in repository_entries(repository):
        relative = path.relative_to(repository)
        for stale in STALE:
            if stale in relative.as_posix():
                fail(f"stale pre-P12 owner remains in source: {relative}")
        if stat.S_ISLNK(mode):
            continue
        text = path.read_bytes().decode("utf-8", errors="replace")
        for stale in STALE:
            if stale in text:
                fail(f"stale pre-P12 owner remains in source: {relative}")

    for path in fixture.rglob("*"):
        if path.is_symlink():
            fail(f"harness must not contain symlinks: {path.relative_to(repository)}")
        if not path.is_file() or "target" in path.parts or path.name == "Cargo.lock":
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN.search(text):
            fail(f"forbidden product, persistence, workload-auth, or proxy token in {path.relative_to(repository)}")
        if "dev-harness" in text:
            fail(f"dev-harness is forbidden in {path.relative_to(repository)}")

    required = {
        fixture / "managed/tests/managed_embedding.rs": MANAGED_CASES,
        fixture / "managed/tests/process_signer.rs": PROCESS_CASES,
        fixture / "standalone/tests/standalone_embedding.rs": STANDALONE_CASES,
    }
    for path, cases in required.items():
        text = path.read_text(encoding="utf-8")
        for case in cases:
            if len(re.findall(rf"\bfn\s+{re.escape(case)}\s*\(", text)) != 1:
                fail(f"required test case must occur exactly once in {path.relative_to(repository)}: {case}")

    surface = (fixture / "surface/src/main.rs").read_text(encoding="utf-8")
    require_block_markers(
        block_after(surface, "fn compile_processor_conformance_surface()"),
        "processor conformance embedding",
        (
            "ProcessorSessionLimits",
            "Scenario::permissive",
            "ScriptedProcessor::new",
            "ClassPolicy::Any",
            "Diagnostics::disabled",
            ".counters()",
        ),
    )
    for obsolete_api in (r"\bAWAF_WIRE_VERSION\b", r"\bACCESS_FLOW_TLS_ALPN\b"):
        if re.search(obsolete_api, surface) is not None:
            fail(f"surface uses obsolete singular Access Flow API: {obsolete_api}")
    require_block_markers(
        block_after(surface, "fn verify_language_neutral_access_fixtures()"),
        "language-neutral Access Flow fixtures",
        (
            "AWAF_WIRE_VERSIONS",
            "awaf.wire_versions()",
            "vector.wire_version()",
            "decoded.wire_version()",
            "decoded.execution_context()",
            "vector.execution_context()",
            "expected.execution_context().cloned()",
            "ACCESS_FLOW_TLS_ALPN_V1",
            "ACCESS_FLOW_TLS_ALPN_V2",
        ),
    )
    for function in (
        "fixture_tls_configs",
        "assert_negotiated_access_flow_tls",
        "verify_tls_pki_round_trip",
        "verify_tls_pki_rejects_wrong_server_name",
        "verify_public_tls_adapter_round_trip",
        "verify_tls_pki_interoperability",
    ):
        if len(re.findall(rf"\bfn\s+{re.escape(function)}\s*\(", surface)) != 1:
            fail(f"required TLS surface function must occur exactly once: {function}")
    require_block_markers(
        block_after(surface, "fn fixture_tls_configs()"),
        "TLS fixture configuration",
        (
            "builder_with_protocol_versions(&[&rustls::version::TLS13])",
            "with_no_client_auth()",
            "with_root_certificates(roots)",
            "ACCESS_FLOW_TLS_ALPN_V2.to_vec()",
            "ACCESS_FLOW_TLS_ALPN_V1.to_vec()",
        ),
    )
    require_block_markers(
        block_after(surface, "async fn verify_tls_pki_round_trip("),
        "TLS fixture round trip",
        (
            "assert_negotiated_access_flow_tls",
            "read_exact",
            "write_all",
            "CLIENT_MESSAGE",
            "SERVER_MESSAGE",
        ),
    )
    require_block_markers(
        block_after(surface, "async fn verify_tls_pki_rejects_wrong_server_name("),
        "TLS wrong-name rejection",
        ("wrong.access-flow.test", "client_result.is_err()", "server", ".is_err()"),
    )
    public_tls_adapter = block_after(
        surface, "async fn verify_public_tls_adapter_round_trip()"
    )
    require_block_markers(
        public_tls_adapter,
        "public TLS adapter round trip",
        (
            "TlsAccessFlowTcpListener::from_std",
            "TlsAccessFlowServerAdapter::new",
            "TlsAccessFlowConnector::with_system_resolver",
            "AccessFlowConnectContext::new",
            "write_access_flow_preface",
            "AccessFlowAllowedPresentations::new",
            "AccessFlowIngressOrigin::RemoteAccessFlow",
            "TlsAccessFlowVersion::Tls13",
            "peer_ip()",
            "AccessFlowWireVersion::Two",
            "wire_version()",
            "ACCESS_FLOW_TLS_ALPN_V2",
            "read_exact",
            "write_all",
            "shutdown",
            "AccessFlowChannelFailure::TlsAuthentication",
            "wrong.access-flow.test",
        ),
    )
    if public_tls_adapter.count(".establish(") != 2:
        fail(
            "public TLS adapter round trip must establish both the successful "
            "and wrong-name server handshakes"
        )
    require_block_markers(
        block_after(surface, "fn verify_tls_pki_interoperability()"),
        "TLS fixture interoperability",
        (
            "verify_tls_pki_round_trip(",
            "verify_tls_pki_rejects_wrong_server_name(",
            "verify_public_tls_adapter_round_trip(",
        ),
    )
    main = block_after(surface, "fn main()")
    if (
        len(
            re.findall(
                r"\bcompile_processor_conformance_surface\s*\(\s*\)\s*;", main
            )
        )
        != 1
    ):
        fail("processor conformance embedding must be invoked exactly once from main")
    if len(re.findall(r"\bverify_tls_pki_interoperability\s*\(\s*\)\s*;", main)) != 1:
        fail("TLS fixture interoperability must be invoked exactly once from main")

    managed = (fixture / "managed/tests/managed_embedding.rs").read_text(encoding="utf-8")
    managed_executor = (
        repository / "crates/http-access-runtime/src/managed_executor.rs"
    ).read_text(encoding="utf-8")
    managed_execute = block_after(managed_executor, "impl ManagedForwardingExecutor")
    audit_at = managed_execute.find(".commit_audit(")
    resolution_at = managed_execute.find(".resolve_and_pin(")
    if audit_at < 0 or resolution_at < 0 or audit_at >= resolution_at:
        fail("managed production audit commit must precede network resolution")
    for marker in (
        "Started",
        "reconcile",
        "replay",
        "Expired",
        "DecisionReasonCategory",
        "assert_eq!",
        "admission_calls",
        "redemption_calls",
        "listener.accept()",
        "origin_closes",
        "terminalizations",
        "renewal_revision",
    ):
        if marker not in managed:
            fail(f"managed non-vacuity marker is missing: {marker}")
    started_audit = block_after(
        managed,
        "async fn managed_started_audit_failure_precedes_resolution_and_redemption()",
    )
    require_block_markers(
        started_audit,
        "started-audit case",
        ("audit.calls.load", "admission_calls.load", "redemption_calls.load", ", 0)", "listener.accept()"),
    )
    for expression, value in (
        (r"audit\.calls\.load\([^)]*\)", 1),
        (r"admission_calls\.load\([^)]*\)", 0),
        (r"redemption_calls\.load\([^)]*\)", 0),
    ):
        require_assert_eq_value(started_audit, "started-audit case", expression, value)
    durable_audit = block_after(
        managed,
        "async fn managed_durable_audit_ledger_reconciles_ambiguous_rows()",
    )
    require_block_markers(
        durable_audit,
        "durable-audit case",
        ("insert_then_error", "reconcile_terminal", "Committed", "AlreadyCommitted", "terminalizations.load"),
    )
    for reconciliation in (
        "TerminalAuditReconciliation::Committed",
        "TerminalAuditReconciliation::AlreadyCommitted",
    ):
        if reconciliation not in durable_audit:
            fail(f"durable-audit exact reconciliation assertion is missing: {reconciliation}")
    terminalization_assertion = re.compile(
        r"assert_eq!\s*\(\s*ledger\.terminalizations\.load\([^)]*\)\s*,\s*1\s*\)",
        re.DOTALL,
    )
    if len(terminalization_assertion.findall(durable_audit)) != 2:
        fail("durable-audit case must assert exactly one terminalization before and after replay")
    replay = block_after(
        managed,
        "async fn managed_reused_handle_is_rejected_after_tls_before_origin_write()",
    )
    require_block_markers(
        replay,
        "replay case",
        ("state.request.binding()", "second_request.binding()", "OneUseRedeemer", "second TLS session closes before HTTP origin write", "redeemer.calls.load"),
    )
    require_assert_eq_value(
        replay,
        "replay case",
        r"redeemer\.calls\.load\([^)]*\)",
        2,
    )
    absolute_expiry = block_after(
        managed,
        "async fn managed_absolute_lease_expiry_closes_origin_once()",
    )
    require_block_markers(
        absolute_expiry,
        "absolute-expiry case",
        ("renewals.load", ">= 2", "original 180ms monotonic cap", "origin_closes.load", "DecisionReasonCategory::Expired, 2", "assert_invalid_renewal_terminal_code().await"),
    )
    require_assert_eq_value(
        absolute_expiry,
        "absolute-expiry case",
        r"origin_closes\.load\([^)]*\)",
        1,
    )
    immutable_cap_timing = re.compile(
        r"assert!\s*\(\s*\(170\.\.=800\)\.contains\(\s*&elapsed_from_claim\s*\)",
        re.DOTALL,
    )
    if immutable_cap_timing.search(absolute_expiry) is None:
        fail("absolute-expiry exact original-cap timing assertion is missing")
    require_block_markers(
        block_after(managed, "async fn assert_invalid_renewal_terminal_code()"),
        "invalid-renewal case",
        ("InvalidRenewalAuthority", "ManagedForwardingExecutor::execute", "origin_closes.load", "DecisionReasonCategory::Expired, 4"),
    )
    require_block_markers(
        block_after(
            managed,
            "async fn managed_lease_revocation_closes_origin_before_failed_terminal()",
        ),
        "lease-revocation case",
        ("ManagedForwardingExecutor::execute", "DecisionReasonCategory::Expired, 3"),
    )
    standalone = (fixture / "standalone/tests/standalone_embedding.rs").read_text(encoding="utf-8")
    for marker in ("ListenerRuntime", "StandaloneRequestFactory", "StandaloneTrusted", "ForwardingExecutor", "RecordingObservation", "begin_shutdown", "stop_admission_and_wait_closed", "shutdown_and_wait", "assert_eq!", "403", "credential"):
        if marker not in standalone:
            fail(f"standalone non-vacuity marker is missing: {marker}")
    factory = block_after(standalone, "impl StandaloneRequestFactory for ConsumerFactory")
    provider = block_after(standalone, "impl DecisionProvider for ConsumerContext")
    dispatch = block_after(standalone, "impl StandaloneDispatch for ConsumerContext")
    for forbidden in (".resolve(", "StandaloneForwarding::new", ".execute(", ".connect("):
        if forbidden in factory:
            fail(f"request factory reaches forwarding work before decision: {forbidden}")
        if forbidden in provider:
            fail(f"decision provider reaches forwarding work before dispatch: {forbidden}")
    for required_marker in (".resolve(", "StandaloneForwarding::new", "forward_dispatches"):
        if required_marker not in dispatch:
            fail(f"dispatch does not exclusively own forwarding work: {required_marker}")
    deny = block_after(
        standalone,
        "async fn standalone_deny_precedes_dns_and_credential_resolution()",
    )
    for counter in ("forward_dispatches", "credential_resolutions", "origin_accepts"):
        assertion = re.compile(
            rf"assert_eq!\s*\(\s*proof\.{counter}\.load\([^)]*\)\s*,\s*0\s*\)",
            re.DOTALL,
        )
        if assertion.search(deny) is None:
            fail(f"deny-before-DNS zero assertion is missing: {counter}")
    if "assert!(lock(&proof.terminal).is_empty())" not in deny:
        fail("deny-before-DNS zero forwarding-terminal assertion is missing")
    tls_origin = block_after(standalone, "async fn tls_origin(")
    if 'request.contains("\\r\\nauthorization: Bearer standalone-consumer-secret\\r\\n")' not in tls_origin:
        fail("TLS origin does not assert receipt of the injected synthetic secret")
    privacy = block_after(
        standalone,
        "async fn standalone_connect_mitm_forwards_and_injects_secret_privately()",
    )
    for corpus in ("observation", "capture", "sanitized_log", "terminal"):
        if f"assert!(!lock(&proof.{corpus}).is_empty())" not in privacy:
            fail(f"CONNECT privacy corpus is vacuous: {corpus}")
    failure = block_after(
        standalone,
        "async fn standalone_origin_failure_after_secret_injection_is_sanitized()",
    )
    for corpus in ("observation", "capture", "sanitized_log", "failure_wire", "terminal"):
        if f"assert!(!lock(&proof.{corpus}).is_empty())" not in failure:
            fail(f"post-injection failure privacy corpus is vacuous: {corpus}")
    secret_check = block_after(standalone, "fn assert_secret_absent(&self)")
    for encoding in ("raw", "STANDARD", "URL_SAFE_NO_PAD", "hex", "!corpus.contains"):
        if encoding not in secret_check:
            fail(f"reversible secret encoding check is missing: {encoding}")
    for marker in ("failure_wire", "windows(reversible_bytes.len())", "window != reversible_bytes"):
        if marker not in secret_check:
            fail(f"raw failure-wire secret check is missing: {marker}")


def validate_metadata(metadata: dict[str, object], repository: pathlib.Path, fixture: pathlib.Path) -> None:
    runtime_version = workspace_version(repository)
    if pathlib.Path(str(metadata.get("workspace_root"))).resolve() != fixture:
        fail("Cargo metadata workspace root is not the exact harness")
    packages = metadata.get("packages")
    members = metadata.get("workspace_members")
    default_members = metadata.get("workspace_default_members")
    if (
        not isinstance(packages, list)
        or not isinstance(members, list)
        or len(members) != 3
        or default_members != members
    ):
        fail("Cargo metadata must expose exactly three workspace members")
    package_by_id = {p.get("id"): p for p in packages if isinstance(p, dict)}
    member_packages = [package_by_id.get(identifier) for identifier in members]
    if {p.get("name") for p in member_packages if isinstance(p, dict)} != {v[0] for v in EXPECTED_MEMBERS.values()}:
        fail("Cargo metadata workspace package set differs from the exact contract")
    expected_member_manifests = {
        (fixture / directory / "Cargo.toml").resolve(): (name, targets)
        for directory, (name, targets) in EXPECTED_MEMBERS.items()
    }
    for member in member_packages:
        if not isinstance(member, dict):
            fail("Cargo metadata workspace member is missing")
        manifest = pathlib.Path(str(member.get("manifest_path"))).resolve()
        expected = expected_member_manifests.get(manifest)
        if expected is None or member.get("name") != expected[0]:
            fail("Cargo metadata member manifest is not an exact owner")
        expected_targets = {
            (kind, name, (manifest.parent / path).resolve())
            for kind, targets in expected[1].items()
            for name, path in targets.items()
        }
        actual_targets = set()
        for target in member.get("targets", []):
            if not isinstance(target, dict):
                fail(f"Cargo metadata target is invalid: {expected[0]}")
            kinds = target.get("kind")
            if not isinstance(kinds, list) or len(kinds) != 1:
                fail(f"Cargo metadata target kind is invalid: {expected[0]}")
            actual_targets.add(
                (
                    kinds[0],
                    target.get("name"),
                    pathlib.Path(str(target.get("src_path"))).resolve(),
                )
            )
        if actual_targets != expected_targets:
            fail(f"Cargo metadata targets differ from the exact contract: {expected[0]}")
    for package in packages:
        if not isinstance(package, dict):
            fail("Cargo metadata contains an invalid package")
        name = package.get("name")
        source = package.get("source")
        manifest = pathlib.Path(str(package.get("manifest_path"))).resolve()
        if source is None:
            if inside(manifest, fixture):
                if manifest not in expected_member_manifests:
                    fail(f"resolved unapproved harness-local path package: {name}")
                continue
            expected = ALLOWED_PATHS.get(str(name))
            if expected is None or manifest != (repository / expected / "Cargo.toml").resolve():
                fail(f"resolved unapproved or misplaced path package: {name}")
            expected_version = {
                "h2": "0.4.16",
                "hyper": "1.10.1",
            }.get(str(name), runtime_version)
            if package.get("version") != expected_version:
                fail(f"resolved path package version is not exact: {name}")
        elif source != CRATES_IO_SOURCE:
            fail(f"resolved dependency uses forbidden source: {name} {source}")
    resolve = metadata.get("resolve")
    nodes = resolve.get("nodes") if isinstance(resolve, dict) else None
    if not isinstance(nodes, list):
        fail("Cargo metadata resolve graph is missing")
    for node in nodes:
        if isinstance(node, dict) and "dev-harness" in node.get("features", []):
            fail("resolved dev-harness feature is forbidden")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", required=True, type=pathlib.Path)
    parser.add_argument("--managed-features", required=True, type=pathlib.Path)
    parser.add_argument("--repository", required=True, type=pathlib.Path)
    parser.add_argument("--fixture", required=True, type=pathlib.Path)
    args = parser.parse_args()
    repository = args.repository.resolve()
    fixture = args.fixture.resolve()
    if fixture != repository / "fixtures/consumer-harness":
        fail("harness path is not exact")
    validate_root(repository, fixture)
    for directory in EXPECTED_MEMBERS:
        validate_member(repository, fixture, directory)
    validate_source(repository, fixture)
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    if not isinstance(metadata, dict):
        fail("Cargo metadata root is invalid")
    validate_metadata(metadata, repository, fixture)
    features = args.managed_features.read_text(encoding="utf-8")
    if "dev-harness" in features:
        fail("managed resolved feature graph enables dev-harness")
    print("P12 consumer harness ownership and embedding readiness passed")


if __name__ == "__main__":
    main()
