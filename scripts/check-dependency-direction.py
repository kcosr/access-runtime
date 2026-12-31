#!/usr/bin/env python3
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWED = {
    "access-async-contracts": set(),
    "access-execution-context": set(),
    "access-flow": {
        "access-async-contracts",
        "access-execution-context",
        "access-identity",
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
    },
    "access-flow-relay": {
        "access-async-contracts",
        "access-execution-context",
        "access-flow",
        "access-identity",
    },
    "access-flow-tls": {
        "access-async-contracts",
        "access-flow",
        "access-flow-relay",
        "access-tls-trust",
    },
    "access-flow-unix": {
        "access-async-contracts",
        "access-flow",
        "access-flow-relay",
    },
    "access-identity": {"access-async-contracts"},
    "access-processor-conformance": {
        "access-async-contracts",
        "access-processor-protocol",
        "access-processor-sdk",
        "access-rpc-session",
    },
    "access-processor-protocol": {
        "access-execution-context",
        "access-identity",
    },
    "access-processor-sdk": {
        "access-async-contracts",
        "access-processor-protocol",
        "access-rpc-session",
    },
    "access-rpc-framing": {"access-async-contracts"},
    "access-rpc-session": set(),
    "access-tls-trust": {
        "access-async-contracts",
        "access-tls-trust-windows",
    },
    "access-tls-trust-windows": set(),
    "http-access-types": {"access-execution-context", "access-identity"},
    "http-access-url": {"http-access-types"},
    "http-access-conformance": {
        "access-async-contracts",
        "access-execution-context",
        "access-identity",
        "http-access-types",
        "http-access-url",
    },
    "http-access-policy-acl": {
        "access-execution-context",
        "access-identity",
        "http-access-types",
        "http-access-url",
    },
    "credential-core": {"http-access-types"},
    "http-access-redaction": {"http-access-types"},
    "http-access-mitm": {"http-access-types", "http-access-url"},
    "http-access-runtime": {
        "access-async-contracts",
        "access-execution-context",
        "access-flow",
        "access-identity",
        "access-tls-trust",
        "credential-core",
        "http-access-mitm",
        "http-access-redaction",
        "http-access-types",
        "http-access-url",
    },
}
TOOL_CRATES = {"pipeline-ownership-check"}
DEV_ALLOWED = {
    "access-processor-protocol": {"access-rpc-session"},
    "access-flow-tls": {"access-identity"},
    "access-flow-unix": {"access-identity"},
    "http-access-policy-acl": {"http-access-conformance"},
    "http-access-redaction": {"http-access-conformance"},
    "http-access-runtime": {"http-access-conformance"},
}

metadata = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT
    )
)
workspace_ids = set(metadata["workspace_members"])
packages = {package["id"]: package for package in metadata["packages"]}
workspace_names = {packages[package_id]["name"] for package_id in workspace_ids}

if workspace_names != set(ALLOWED) | TOOL_CRATES:
    print(
        f"workspace crates differ from the reviewed shared set: {sorted(workspace_names)}",
        file=sys.stderr,
    )
    sys.exit(1)

failed = False
for package_id in sorted(workspace_ids, key=lambda item: packages[item]["name"]):
    package = packages[package_id]
    if package["name"] in TOOL_CRATES:
        continue
    internal = {
        dependency["name"]
        for dependency in package["dependencies"]
        if dependency["name"] in workspace_names and dependency["kind"] != "dev"
    }
    forbidden = internal - ALLOWED[package["name"]]
    internal_dev = {
        dependency["name"]
        for dependency in package["dependencies"]
        if dependency["name"] in workspace_names and dependency["kind"] == "dev"
    }
    forbidden_dev = internal_dev - ALLOWED[package["name"]] - DEV_ALLOWED.get(
        package["name"], set()
    )
    if forbidden or forbidden_dev:
        failed = True
        if forbidden:
            print(
                f"{package['name']} has forbidden internal dependencies: {sorted(forbidden)}",
                file=sys.stderr,
            )
        if forbidden_dev:
            print(
                f"{package['name']} has forbidden internal dev-dependencies: {sorted(forbidden_dev)}",
                file=sys.stderr,
            )

if failed:
    sys.exit(1)
print("dependency direction check passed")
