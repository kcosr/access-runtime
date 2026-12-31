#!/usr/bin/env python3
"""Check the single supported Rust toolchain and owned rust-version metadata.

`rust-toolchain.toml` selects the exact supported stable release. The active
`rustc` and `cargo` must report that release, and every repository-owned
manifest and the Clippy MSRV must declare its major.minor version. Vendored
third-party manifests keep their upstream metadata.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
EXCLUDED_DIRECTORIES = {Path(".git"), Path("third_party")}
CHANNEL = re.compile(r"(?P<major>[0-9]+)\.(?P<minor>[0-9]+)\.(?P<patch>[0-9]+)")
EXPECTED_COMPONENTS = ["rustfmt", "clippy"]


class ToolchainError(ValueError):
    pass


def load_toml(path: Path) -> dict:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ToolchainError(f"cannot read {path.relative_to(ROOT)}: {error}") from error


def toolchain_channel() -> str:
    document = load_toml(ROOT / "rust-toolchain.toml")
    if set(document) != {"toolchain"} or not isinstance(document["toolchain"], dict):
        raise ToolchainError("rust-toolchain.toml must contain only a [toolchain] table")
    toolchain = document["toolchain"]
    if set(toolchain) != {"channel", "components"}:
        raise ToolchainError(
            "rust-toolchain.toml [toolchain] must declare exactly channel and components"
        )
    channel = toolchain["channel"]
    if not isinstance(channel, str) or CHANNEL.fullmatch(channel) is None:
        raise ToolchainError(
            "rust-toolchain.toml channel must be an exact stable release such as 1.99.1"
        )
    if toolchain["components"] != EXPECTED_COMPONENTS:
        raise ToolchainError(
            "rust-toolchain.toml components must be exactly ['rustfmt', 'clippy']"
        )
    return channel


def supported_rust_version(channel: str) -> str:
    match = CHANNEL.fullmatch(channel)
    assert match is not None
    return f"{match['major']}.{match['minor']}"


def active_version(tool: str) -> str:
    try:
        output = subprocess.run(
            [tool, "-V"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise ToolchainError(f"cannot run {tool} -V: {error}") from error
    fields = output.split()
    if len(fields) < 2 or fields[0] != tool:
        raise ToolchainError(f"unexpected {tool} -V output: {output.strip()!r}")
    return fields[1]


def owned_manifests() -> list[Path]:
    manifests = []
    for directory, directories, filenames in os.walk(ROOT, topdown=True):
        parent = Path(directory)
        retained = []
        for name in sorted(directories):
            path = parent / name
            relative = path.relative_to(ROOT)
            if (
                relative in EXCLUDED_DIRECTORIES
                or path.is_symlink()
                or (path / "CACHEDIR.TAG").is_file()
            ):
                continue
            retained.append(name)
        directories[:] = retained
        if "Cargo.toml" in filenames:
            manifests.append(parent / "Cargo.toml")
    return sorted(manifests)


def check_manifests(expected: str) -> int:
    documents = {manifest: load_toml(manifest) for manifest in owned_manifests()}
    root_manifest = ROOT / "Cargo.toml"
    if root_manifest not in documents:
        raise ToolchainError("Cargo.toml is missing")
    workspace_versions = {
        manifest.parent: document["workspace"].get("package", {}).get("rust-version")
        for manifest, document in documents.items()
        if isinstance(document.get("workspace"), dict)
    }
    if workspace_versions.get(ROOT) != expected:
        raise ToolchainError(
            f"Cargo.toml [workspace.package] rust-version must be exactly {expected!r}"
        )

    checked = 0
    for manifest, document in documents.items():
        relative = manifest.relative_to(ROOT)
        workspace_version = workspace_versions.get(manifest.parent)
        if workspace_version is not None:
            if workspace_version != expected:
                raise ToolchainError(
                    f"{relative} [workspace.package] rust-version must be exactly {expected!r}"
                )
            checked += 1
        package = document.get("package")
        if package is None:
            continue
        rust_version = package.get("rust-version")
        if rust_version == {"workspace": True}:
            workspace = next(
                (
                    directory
                    for directory in (manifest.parent, *manifest.parent.parents)
                    if directory in workspace_versions
                ),
                None,
            )
            if workspace is None or workspace_versions[workspace] != expected:
                raise ToolchainError(
                    f"{relative} inherits rust-version from a workspace that does not "
                    f"declare {expected!r}"
                )
        elif rust_version != expected:
            raise ToolchainError(
                f"{relative} package rust-version must be exactly {expected!r} "
                "or inherit the workspace value"
            )
        checked += 1
    return checked


def check_clippy(expected: str) -> None:
    document = load_toml(ROOT / "clippy.toml")
    if document.get("msrv") != expected:
        raise ToolchainError(f"clippy.toml msrv must be exactly {expected!r}")


def main() -> int:
    try:
        channel = toolchain_channel()
        expected = supported_rust_version(channel)
        for tool in ("rustc", "cargo"):
            version = active_version(tool)
            if version != channel:
                raise ToolchainError(
                    f"active {tool} reports {version}; rust-toolchain.toml selects {channel}"
                )
        checked = check_manifests(expected)
        check_clippy(expected)
    except ToolchainError as error:
        print(f"supported toolchain check failed: {error}", file=sys.stderr)
        return 1

    print(
        f"supported toolchain check passed: Rust {channel}; "
        f"rust-version {expected} in {checked} owned manifest entries and clippy.toml"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
