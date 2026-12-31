#!/usr/bin/env python3
"""Enforce the P11 MITM certificate, storage, and inbound TLS dependency boundary."""

import pathlib
import sys
import tomllib


ROOT = pathlib.Path(__file__).resolve().parent.parent
ROOT_MANIFEST = ROOT / "Cargo.toml"
ACCESS_FLOW_TLS_MANIFEST = ROOT / "crates/access-flow-tls/Cargo.toml"
MITM_MANIFEST = ROOT / "crates/http-access-mitm/Cargo.toml"
RUNTIME_MANIFEST = ROOT / "crates/http-access-runtime/Cargo.toml"
MANAGED_HARNESS_MANIFEST = ROOT / "fixtures/consumer-harness/managed/Cargo.toml"
LOCKFILES = (
    ROOT / "Cargo.lock",
    ROOT / "fixtures/consumer-harness/Cargo.lock",
)
DENYFILE = ROOT / "deny.toml"

EXPECTED_WORKSPACE = {
    "lru": {"version": "=0.18.2", "default-features": False},
    "p256": {
        "version": "=0.14.0",
        "default-features": False,
        "features": ["ecdsa", "pem", "pkcs8", "std"],
    },
    "rustls-pki-types": "=1.15.0",
    "rustls": {
        "version": "=0.23.46",
        "default-features": False,
        "features": ["ring", "std", "tls12"],
    },
    "rustix": {
        "version": "=1.1.6",
        "default-features": False,
        "features": ["std", "fs", "process"],
    },
    "tokio-rustls": {
        "version": "=0.26.4",
        "default-features": False,
        "features": ["ring", "tls12"],
    },
    "rustls-webpki": {
        "version": "=0.103.16",
        "default-features": False,
        "features": ["alloc", "ring", "std"],
    },
    "x509-cert": {"version": "=0.3.0", "default-features": False},
}
EXPECTED_TLS_FAMILY_OCCURRENCES = {
    ("rustls", "rustls"): {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (pathlib.Path("crates/access-flow-tls/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("crates/access-tls-trust/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("crates/http-access-mitm/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("crates/http-access-runtime/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("fixtures/consumer-harness/managed/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("fixtures/consumer-harness/standalone/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("fixtures/consumer-harness/surface/Cargo.toml"), ("dependencies",)),
    },
    ("tokio-rustls", "tokio-rustls"): {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (pathlib.Path("crates/access-flow-tls/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("crates/http-access-mitm/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("crates/http-access-runtime/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("fixtures/consumer-harness/managed/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("fixtures/consumer-harness/standalone/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("fixtures/consumer-harness/surface/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("third_party/h2/Cargo.toml"), ("dev-dependencies",)),
    },
    ("rustls-webpki", "rustls-webpki"): {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (pathlib.Path("crates/access-flow-tls/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("crates/http-access-mitm/Cargo.toml"), ("dependencies",)),
    },
}
EXPECTED_OCCURRENCES = {
    "lru": {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (
            pathlib.Path("crates/http-access-mitm/Cargo.toml"),
            ("dependencies",),
        ),
    },
    "p256": {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (
            pathlib.Path("crates/access-tls-trust/Cargo.toml"),
            ("dev-dependencies",),
        ),
        (
            pathlib.Path("crates/http-access-mitm/Cargo.toml"),
            ("dependencies",),
        ),
        (
            pathlib.Path("fixtures/consumer-harness/managed/Cargo.toml"),
            ("dependencies",),
        ),
    },
    "rustls-pki-types": {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (
            pathlib.Path("crates/access-flow-tls/Cargo.toml"),
            ("dependencies",),
        ),
        (
            pathlib.Path("crates/http-access-mitm/Cargo.toml"),
            ("dependencies",),
        ),
    },
    "rustix": {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (
            pathlib.Path("crates/access-flow-relay/Cargo.toml"),
            ("target", 'cfg(target_os = "linux")', "dependencies"),
        ),
        (
            pathlib.Path("crates/access-flow-tls/Cargo.toml"),
            ("target", "cfg(unix)", "dependencies"),
        ),
        (
            pathlib.Path("crates/access-flow-unix/Cargo.toml"),
            ("target", "cfg(unix)", "dependencies"),
        ),
        (
            pathlib.Path("crates/access-processor-conformance/Cargo.toml"),
            ("target", "cfg(unix)", "dependencies"),
        ),
        (
            pathlib.Path("crates/access-flow-unix/Cargo.toml"),
            ("dev-dependencies",),
        ),
        (
            pathlib.Path("crates/access-tls-trust/Cargo.toml"),
            ("dependencies",),
        ),
        (
            pathlib.Path("crates/http-access-mitm/Cargo.toml"),
            ("target", "cfg(unix)", "dependencies"),
        ),
    },
    "x509-cert": {
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (
            pathlib.Path("crates/access-flow-tls/Cargo.toml"),
            ("dependencies",),
        ),
        (
            pathlib.Path("crates/access-tls-trust/Cargo.toml"),
            ("dev-dependencies",),
        ),
        (
            pathlib.Path("crates/http-access-mitm/Cargo.toml"),
            ("dependencies",),
        ),
        (
            pathlib.Path("crates/http-access-mitm/Cargo.toml"),
            ("dev-dependencies",),
        ),
        (
            pathlib.Path("crates/http-access-runtime/Cargo.toml"),
            ("dependencies",),
        ),
        (
            pathlib.Path("fixtures/consumer-harness/managed/Cargo.toml"),
            ("dependencies",),
        ),
    },
}
EXPECTED_RESOLVED = {
    "lru": "0.18.2",
    "p256": "0.14.0",
    "rustls-pki-types": "1.15.0",
    "rustix": "1.1.6",
    "x509-cert": "0.3.0",
}
EXPECTED_TLS_FAMILY_RESOLVED = {
    "rustls": ["0.23.46"],
    "rustls-webpki": ["0.103.16"],
    "tokio-rustls": ["0.26.4"],
}
FORBIDDEN = {"fs2", "rcgen", "rustls-pemfile", "time", "x509-parser"}
DEPENDENCY_SECTIONS = {"dependencies", "dev-dependencies", "build-dependencies"}
PACKAGE_ALIASES: dict[str, str] = {}


def fail(message: str) -> None:
    print(f"P11 MITM dependency shape violation: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_toml(path: pathlib.Path) -> dict[str, object]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read {path.relative_to(ROOT)}: {error}")


def dependency_name(authored_name: str, specification: object) -> str:
    if isinstance(specification, dict):
        package = specification.get(
            "package", PACKAGE_ALIASES.get(authored_name, authored_name)
        )
        if not isinstance(package, str):
            fail(f"dependency {authored_name} has a non-string package name")
        return package
    return authored_name


def normalized_specification(specification: object) -> object:
    if not isinstance(specification, dict):
        return specification
    normalized = dict(specification)
    features = normalized.get("features")
    if isinstance(features, list) and all(isinstance(feature, str) for feature in features):
        normalized["features"] = sorted(features)
    return normalized


def dependency_occurrences(
    document: object,
    manifest: pathlib.Path,
    path: tuple[str, ...] = (),
) -> list[tuple[str, str, pathlib.Path, tuple[str, ...]]]:
    if not isinstance(document, dict):
        return []
    occurrences = []
    for key, value in document.items():
        child_path = (*path, key)
        if key in DEPENDENCY_SECTIONS and isinstance(value, dict):
            for authored_name, specification in value.items():
                occurrences.append(
                    (
                        authored_name,
                        dependency_name(authored_name, specification),
                        manifest.relative_to(ROOT),
                        child_path,
                    )
                )
        elif isinstance(value, dict):
            occurrences.extend(dependency_occurrences(value, manifest, child_path))
    return occurrences


root = load_toml(ROOT_MANIFEST)
workspace = root.get("workspace")
if not isinstance(workspace, dict):
    fail("root manifest lacks [workspace]")
workspace_dependencies = workspace.get("dependencies")
if not isinstance(workspace_dependencies, dict):
    fail("root manifest lacks [workspace.dependencies]")

for name, expected in EXPECTED_WORKSPACE.items():
    actual = workspace_dependencies.get(name)
    if normalized_specification(actual) != normalized_specification(expected):
        fail(f"workspace {name} specification must be exactly {expected!r}, found {actual!r}")

mitm = load_toml(MITM_MANIFEST)
mitm_dependencies = mitm.get("dependencies")
if not isinstance(mitm_dependencies, dict):
    fail("MITM manifest lacks [dependencies]")
for name in (
    "lru",
    "p256",
    "rustls",
    "rustls-pki-types",
    "tokio-rustls",
    "rustls-webpki",
):
    if mitm_dependencies.get(name) != {"workspace": True}:
        fail(f"MITM {name} dependency must inherit the workspace specification")
expected_mitm_x509 = {"workspace": True, "features": ["builder", "hazmat"]}
if normalized_specification(mitm_dependencies.get("x509-cert")) != expected_mitm_x509:
    fail(
        "MITM x509-cert dependency must inherit the workspace specification "
        "with exactly builder and hazmat"
    )
mitm_dev_dependencies = mitm.get("dev-dependencies")
if not isinstance(mitm_dev_dependencies, dict) or normalized_specification(
    mitm_dev_dependencies.get("x509-cert")
) != expected_mitm_x509:
    fail(
        "MITM development x509-cert dependency must inherit the workspace "
        "specification with exactly builder and hazmat"
    )

access_flow_tls = load_toml(ACCESS_FLOW_TLS_MANIFEST)
access_flow_tls_dependencies = access_flow_tls.get("dependencies")
if not isinstance(access_flow_tls_dependencies, dict):
    fail("Access Flow TLS manifest lacks [dependencies]")
if access_flow_tls_dependencies.get("rustls-webpki") != {"workspace": True}:
    fail("Access Flow TLS rustls-webpki must inherit the workspace specification")
if normalized_specification(access_flow_tls_dependencies.get("x509-cert")) != {
    "workspace": True,
    "features": ["hazmat"],
}:
    fail(
        "Access Flow TLS x509-cert must inherit the workspace specification "
        "with exactly hazmat"
    )
access_flow_tls_targets = access_flow_tls.get("target")
access_flow_tls_unix_target = (
    access_flow_tls_targets.get("cfg(unix)")
    if isinstance(access_flow_tls_targets, dict)
    else None
)
access_flow_tls_unix_dependencies = (
    access_flow_tls_unix_target.get("dependencies")
    if isinstance(access_flow_tls_unix_target, dict)
    else None
)
if not isinstance(
    access_flow_tls_unix_dependencies, dict
) or access_flow_tls_unix_dependencies.get("rustix") != {"workspace": True}:
    fail(
        "Access Flow TLS rustix dependency must inherit the workspace "
        "specification in the Unix target table"
    )

runtime = load_toml(RUNTIME_MANIFEST)
runtime_dependencies = runtime.get("dependencies")
if not isinstance(runtime_dependencies, dict) or runtime_dependencies.get("x509-cert") != {
    "workspace": True
}:
    fail("HTTP Access Runtime x509-cert must inherit the workspace specification")

managed_harness = load_toml(MANAGED_HARNESS_MANIFEST)
managed_harness_dependencies = managed_harness.get("dependencies")
expected_managed_x509 = {
    "version": "=0.3.0",
    "default-features": False,
    "features": ["builder", "hazmat"],
}
if not isinstance(
    managed_harness_dependencies, dict
) or normalized_specification(
    managed_harness_dependencies.get("x509-cert")
) != normalized_specification(expected_managed_x509):
    fail(
        "managed consumer harness x509-cert specification must be exactly "
        f"{expected_managed_x509!r}"
    )

targets = mitm.get("target")
unix_target = targets.get("cfg(unix)") if isinstance(targets, dict) else None
unix_dependencies = (
    unix_target.get("dependencies") if isinstance(unix_target, dict) else None
)
if not isinstance(unix_dependencies, dict):
    fail("MITM manifest lacks [target.'cfg(unix)'.dependencies]")
if unix_dependencies.get("rustix") != {"workspace": True}:
    fail("MITM rustix dependency must inherit the workspace specification")

actual_occurrences: dict[str, list[tuple[pathlib.Path, tuple[str, ...]]]] = {
    name: [] for name in EXPECTED_OCCURRENCES
}
actual_tls_family_occurrences: dict[
    tuple[str, str], list[tuple[pathlib.Path, tuple[str, ...]]]
] = {identity: [] for identity in EXPECTED_TLS_FAMILY_OCCURRENCES}
for manifest in ROOT.rglob("Cargo.toml"):
    if "target" in manifest.parts or ".git" in manifest.parts:
        continue
    for authored_name, name, relative_manifest, table_path in dependency_occurrences(
        load_toml(manifest), manifest
    ):
        if name in FORBIDDEN:
            fail(
                f"forbidden authored dependency {name} in "
                f"{relative_manifest}:{'.'.join(table_path)}"
            )
        if name in actual_occurrences:
            if name == "x509-cert" and authored_name != name:
                fail(
                    f"X.509 package {name} uses unexpected authored dependency "
                    f"{authored_name} in {relative_manifest}:{'.'.join(table_path)}"
                )
            actual_occurrences[name].append((relative_manifest, table_path))
        identity = (authored_name, name)
        if name in EXPECTED_TLS_FAMILY_RESOLVED:
            if identity not in actual_tls_family_occurrences:
                fail(
                    f"TLS package {name} uses unexpected authored dependency "
                    f"{authored_name} in {relative_manifest}:{'.'.join(table_path)}"
                )
            actual_tls_family_occurrences[identity].append(
                (relative_manifest, table_path)
            )

for name, expected in EXPECTED_OCCURRENCES.items():
    actual = actual_occurrences[name]
    if set(actual) != expected or len(actual) != len(expected):
        fail(
            f"{name} authored placement differs from the exact boundary; "
            f"expected {sorted(map(str, expected))!r}, found {sorted(map(str, actual))!r}"
        )

for identity, expected in EXPECTED_TLS_FAMILY_OCCURRENCES.items():
    actual = actual_tls_family_occurrences[identity]
    if set(actual) != expected or len(actual) != len(expected):
        authored_name, package_name = identity
        fail(
            f"{authored_name} ({package_name}) authored placement differs from the exact "
            f"TLS family boundary; expected {sorted(map(str, expected))!r}, "
            f"found {sorted(map(str, actual))!r}"
        )

for lockfile in LOCKFILES:
    relative_lockfile = lockfile.relative_to(ROOT)
    lock = load_toml(lockfile)
    packages = lock.get("package")
    if not isinstance(packages, list):
        fail(f"{relative_lockfile} lacks package records")

    resolved: dict[str, list[str]] = {}
    for package in packages:
        if not isinstance(package, dict):
            fail(f"{relative_lockfile} has an invalid package record")
        name = package.get("name")
        version = package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            fail(f"{relative_lockfile} package record lacks a string name or version")
        resolved.setdefault(name, []).append(version)

    for name in sorted(FORBIDDEN):
        if name in resolved:
            fail(
                f"{relative_lockfile} has forbidden resolved package "
                f"{name} {sorted(resolved[name])!r}"
            )

    for name, expected_version in EXPECTED_RESOLVED.items():
        actual_versions = resolved.get(name, [])
        if actual_versions != [expected_version]:
            fail(
                f"{relative_lockfile} resolved {name} version must be exactly "
                f"{expected_version}; found {actual_versions!r}"
            )

    for name, expected_versions in EXPECTED_TLS_FAMILY_RESOLVED.items():
        actual_versions = resolved.get(name, [])
        if actual_versions != expected_versions:
            fail(
                f"{relative_lockfile} resolved {name} versions must be exactly "
                f"{expected_versions!r}; found {actual_versions!r}"
            )

deny = load_toml(DENYFILE)
advisories = deny.get("advisories")
ignored_advisories = advisories.get("ignore") if isinstance(advisories, dict) else None
if ignored_advisories != []:
    fail(f"deny.toml advisory ignore list must be empty; found {ignored_advisories!r}")
bans = deny.get("bans")
skips = bans.get("skip") if isinstance(bans, dict) else None
if not isinstance(skips, list):
    fail("deny.toml lacks the exact [bans].skip list")
for skip in skips:
    if not isinstance(skip, dict):
        fail("deny.toml contains an invalid [bans].skip entry")
    name = skip.get("name")
    if name in EXPECTED_TLS_FAMILY_RESOLVED:
        fail(f"deny.toml must not skip shared TLS package {name}")

print("P11 MITM dependency shape passed")
