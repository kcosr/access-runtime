#!/usr/bin/env python3
import json
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
with (ROOT / "Cargo.toml").open("rb") as workspace_manifest:
    EXACT_VERSION = "=" + tomllib.load(workspace_manifest)["workspace"]["package"]["version"]
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
VENDORED_HYPER_MANIFEST = (ROOT / "third_party/hyper/Cargo.toml").resolve()
VENDORED_H2_MANIFEST = (ROOT / "third_party/h2/Cargo.toml").resolve()
ALLOWED_SOURCE_OVERRIDES = {
    (ROOT / "Cargo.toml").resolve(): {
        "patch": {
            "crates-io": {
                "h2": {"path": "third_party/h2"},
                "hyper": {"path": "third_party/hyper"},
            }
        }
    },
    (ROOT / "fixtures/consumer-harness/Cargo.toml").resolve(): {
        "patch": {
            "crates-io": {
                "h2": {"path": "../../third_party/h2"},
                "hyper": {"path": "../../third_party/hyper"},
            }
        }
    },
}
DEPENDENCY_SECTIONS = {"dependencies", "dev-dependencies", "build-dependencies"}
SHARED_CRATES = {
    "access-async-contracts",
    "access-execution-context",
    "access-flow",
    "access-flow-conformance",
    "access-flow-relay",
    "access-flow-tls",
    "access-flow-unix",
    "access-identity",
    "access-processor-conformance",
    "access-processor-protocol",
    "access-processor-sdk",
    "access-rpc-framing",
    "access-rpc-session",
    "access-tls-trust",
    "access-tls-trust-windows",
    "credential-core",
    "http-access-conformance",
    "http-access-mitm",
    "http-access-policy-acl",
    "http-access-redaction",
    "http-access-runtime",
    "http-access-types",
    "http-access-url",
}

metadata = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT
    )
)
workspace_ids = set(metadata["workspace_members"])
external = [package for package in metadata["packages"] if package["id"] not in workspace_ids]
failed = False


def validate_dependency_table(table: dict[str, object], manifest: pathlib.Path) -> None:
    global failed
    for name, specification in table.items():
        dependency_name = name
        if isinstance(specification, dict):
            dependency_name = str(specification.get("package", name))
        if dependency_name in SHARED_CRATES and not isinstance(specification, dict):
            failed = True
            print(
                f"shared dependency requires a dependency table: {manifest}:{name}",
                file=sys.stderr,
            )
        if not isinstance(specification, dict):
            continue
        if "git" in specification:
            failed = True
            print(f"Git dependency forbidden: {manifest}:{name}", file=sys.stderr)
        path = specification.get("path")
        if path is not None:
            if pathlib.Path(path).is_absolute() or str(path).startswith("file://"):
                failed = True
                print(f"absolute or file dependency forbidden: {manifest}:{name}", file=sys.stderr)
            else:
                resolved = (manifest.parent / path).resolve()
                if not resolved.is_relative_to(ROOT):
                    failed = True
                    print(f"dependency path escapes repository: {manifest}:{name}", file=sys.stderr)
        if dependency_name in SHARED_CRATES and not specification.get("workspace", False):
            if path is None or specification.get("version") != EXACT_VERSION:
                failed = True
                print(
                    f"shared dependency requires relative path plus version = \"{EXACT_VERSION}\": {manifest}:{name}",
                    file=sys.stderr,
                )


def walk_tables(value: object, manifest: pathlib.Path) -> None:
    if not isinstance(value, dict):
        return
    for key, child in value.items():
        if key in DEPENDENCY_SECTIONS and isinstance(child, dict):
            validate_dependency_table(child, manifest)
        else:
            walk_tables(child, manifest)


for manifest in ROOT.rglob("Cargo.toml"):
    if "target" in manifest.parts or ".git" in manifest.parts:
        continue
    document = tomllib.loads(manifest.read_text(encoding="utf-8"))
    overrides = {section: document[section] for section in ("patch", "replace") if section in document}
    expected_overrides = ALLOWED_SOURCE_OVERRIDES.get(manifest.resolve(), {})
    if overrides != expected_overrides:
        failed = True
        print(
            f"dependency source overrides must be exactly {expected_overrides}: {manifest}",
            file=sys.stderr,
        )
    walk_tables(document, manifest)

for package in external:
    source = package.get("source") or ""
    manifest_path = pathlib.Path(package["manifest_path"]).resolve()
    is_vendored_hyper = (
        package["name"] == "hyper"
        and package["version"] == "1.10.1"
        and manifest_path == VENDORED_HYPER_MANIFEST
        and source == ""
    )
    is_vendored_h2 = (
        package["name"] == "h2"
        and package["version"] == "0.4.16"
        and manifest_path == VENDORED_H2_MANIFEST
        and source == ""
    )
    if source != CRATES_IO_SOURCE and not (is_vendored_hyper or is_vendored_h2):
        failed = True
        print(f"external dependency has forbidden source: {package['name']} {source}", file=sys.stderr)

required_tools = [("cargo-deny", "cargo-deny 0.20.2")]
if external:
    required_tools.append(("cargo-audit", "cargo-audit 0.22.2"))

for package, expected_version in required_tools:
    try:
        actual_version = subprocess.check_output(
            [package, "--version"], cwd=ROOT, text=True
        ).strip()
        if actual_version != expected_version:
            print(
                f"expected {expected_version}, found {actual_version}", file=sys.stderr
            )
            failed = True
    except (FileNotFoundError, subprocess.CalledProcessError):
        print(f"{package} is required", file=sys.stderr)
        failed = True

if not failed:
    subprocess.run(
        ["cargo", "deny", "--locked", "check", "bans", "licenses", "sources"],
        cwd=ROOT,
        check=True,
    )
    if external:
        for lockfile in (
            "Cargo.lock",
            "fixtures/consumer-harness/Cargo.lock",
            "scripts/tests/fixtures/hyper/Cargo.lock",
        ):
            subprocess.run(
                [
                    "cargo",
                    "audit",
                    "--file",
                    lockfile,
                    "--no-fetch",
                    "--no-yanked",
                    "--deny",
                    "warnings",
                ],
                cwd=ROOT,
                check=True,
            )

if not external:
    print("advisory and license audit passed: no third-party dependency surface")

if failed:
    sys.exit(1)
print("dependency source and license policy check passed")
