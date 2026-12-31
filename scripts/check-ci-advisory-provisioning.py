#!/usr/bin/env python3
"""Check that CI provisions RustSec before running offline repository checks.

Rust is installed from `rust-toolchain.toml` before the pinned policy tools are
built, so the tools and every gate run on the single supported toolchain.
"""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
API_NIGHTLY = "nightly-2026-07-13"
EXPECTED_TOOLCHAIN_STEP = "      - name: Install Rust and required targets"
EXPECTED_TOOLCHAIN_FILE_INSTALL = "rustup toolchain install --profile minimal"
EXPECTED_NIGHTLY_INSTALL = f"rustup toolchain install {API_NIGHTLY} --profile minimal"
EXPECTED_INSTALL_STEP = "      - name: Install pinned repository policy tools"
EXPECTED_AUDIT_INSTALL = (
    "          cargo install cargo-audit --version 0.22.2 --locked"
)
EXPECTED_DENY_INSTALL = "          cargo install cargo-deny --version 0.20.2 --locked"
EXPECTED_PROVISION_STEP = "      - name: Provision RustSec advisory database"
EXPECTED_AUDITS = [
    "          cargo audit --deny warnings",
    "          cargo audit --no-fetch --deny warnings --file fixtures/consumer-harness/Cargo.lock",
    "          cargo audit --no-fetch --deny warnings --file scripts/tests/fixtures/hyper/Cargo.lock",
]
EXPECTED_GATE_STEP = "      - name: Gate R"
EXPECTED_REPOSITORY_STEP = "      - name: Repository policy and portability checks"


class WorkflowError(ValueError):
    pass


def unique_index(lines: list[str], expected: str, description: str) -> int:
    indexes = [index for index, line in enumerate(lines) if line == expected]
    if len(indexes) != 1:
        raise WorkflowError(
            f"expected exactly one {description}; found {len(indexes)}"
        )
    return indexes[0]


def toolchain_channel() -> str:
    try:
        with (ROOT / "rust-toolchain.toml").open("rb") as handle:
            channel = tomllib.load(handle)["toolchain"]["channel"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as error:
        raise WorkflowError(f"cannot read the rust-toolchain.toml channel: {error}") from error
    if not isinstance(channel, str):
        raise WorkflowError("rust-toolchain.toml channel must be a string")
    return channel


def validate_rustup_commands(lines: list[str], channel: str) -> None:
    target_prefix = f"rustup target add --toolchain {channel} "
    for line in lines:
        command = line.strip()
        if not command.startswith("rustup "):
            continue
        if command.startswith("rustup default"):
            raise WorkflowError("CI must not select a rustup default toolchain")
        if command.startswith("rustup toolchain install") and command not in {
            EXPECTED_TOOLCHAIN_FILE_INSTALL,
            EXPECTED_NIGHTLY_INSTALL,
        }:
            raise WorkflowError(
                "CI must install Rust from rust-toolchain.toml or the pinned API "
                f"nightly only: {command}"
            )
        if command.startswith("rustup target add") and not command.startswith(
            target_prefix
        ):
            raise WorkflowError(
                f"CI target installation must use --toolchain {channel}: {command}"
            )


def validate(lines: list[str], channel: str) -> None:
    validate_rustup_commands(lines, channel)
    toolchain_step = unique_index(lines, EXPECTED_TOOLCHAIN_STEP, "Rust install step")
    if lines[toolchain_step + 1 : toolchain_step + 3] != [
        "        run: |",
        f"          {EXPECTED_TOOLCHAIN_FILE_INSTALL}",
    ]:
        raise WorkflowError(
            "the Rust install step must first install rust-toolchain.toml with: "
            f"{EXPECTED_TOOLCHAIN_FILE_INSTALL}"
        )
    install_step = unique_index(lines, EXPECTED_INSTALL_STEP, "pinned tool install step")
    audit_install = unique_index(lines, EXPECTED_AUDIT_INSTALL, "pinned cargo-audit install")
    deny_install = unique_index(lines, EXPECTED_DENY_INSTALL, "pinned cargo-deny install")
    provision_step = unique_index(
        lines, EXPECTED_PROVISION_STEP, "RustSec provisioning step"
    )
    gate_step = unique_index(lines, EXPECTED_GATE_STEP, "Gate R step")
    repository_step = unique_index(
        lines, EXPECTED_REPOSITORY_STEP, "repository check step"
    )

    commands = ["        run: |", *EXPECTED_AUDITS]
    block = lines[provision_step + 1 : provision_step + 1 + len(commands)]
    if block != commands or [line for line in lines if "cargo audit" in line] != EXPECTED_AUDITS:
        raise WorkflowError(
            "CI must audit the workspace and both test locks with warnings denied and yank checks"
        )

    if not (
        toolchain_step
        < install_step
        < audit_install
        < deny_install
        < provision_step
        < gate_step
        < repository_step
    ):
        raise WorkflowError(
            "RustSec provisioning must follow the Rust and pinned cargo-audit "
            "installs and precede Gate R and repository checks"
        )


def main() -> int:
    workflow = Path(
        os.environ.get("ACCESS_RUNTIME_CI_WORKFLOW", ROOT / ".github/workflows/ci.yml")
    )
    try:
        validate(workflow.read_text(encoding="utf-8").splitlines(), toolchain_channel())
    except (OSError, UnicodeError, WorkflowError) as error:
        print(f"CI advisory provisioning check failed: {error}", file=sys.stderr)
        return 1

    print("CI advisory provisioning check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
