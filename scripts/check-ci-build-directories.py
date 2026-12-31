#!/usr/bin/env python3
"""Check the hosted CI build-directory lifecycle and disk instrumentation."""

from __future__ import annotations

import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent

GATE_BLOCK = [
    "      - name: Gate R",
    "        env:",
    "          CARGO_TARGET_DIR: ${{ runner.temp }}/access-runtime-gate-r-target",
    "        run: |",
    "          df -h /",
    "          scripts/gate-r.sh",
]
GATE_CLEAN_BLOCK = [
    "      - name: Clear Gate R build directory",
    "        continue-on-error: true",
    "        if: always()",
    "        env:",
    "          CARGO_TARGET_DIR: ${{ runner.temp }}/access-runtime-gate-r-target",
    "        run: |",
    "          df -h /",
    '          du -sh "$CARGO_TARGET_DIR" 2>/dev/null || true',
    '          rm -rf -- "$CARGO_TARGET_DIR"',
    '          test ! -e "$CARGO_TARGET_DIR"',
    "          df -h /",
]
REPOSITORY_BLOCK = [
    "      - name: Repository policy and portability checks",
    "        env:",
    "          ACCESS_RUNTIME_COMPILE_TARGETS: x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu",
    '          CARGO_INCREMENTAL: "0"',
    '          CARGO_PROFILE_DEV_DEBUG: "0"',
    '          CARGO_PROFILE_TEST_DEBUG: "0"',
    "          CARGO_TARGET_DIR: ${{ runner.temp }}/access-runtime-repository-target",
    "        run: |",
    '          test ! -e "${{ runner.temp }}/access-runtime-gate-r-target"',
    "          df -h /",
    "          scripts/check-repository.sh",
]
REPOSITORY_CLEAN_BLOCK = [
    "      - name: Clear repository build directory",
    "        continue-on-error: true",
    "        if: always()",
    "        env:",
    "          CARGO_TARGET_DIR: ${{ runner.temp }}/access-runtime-repository-target",
    "        run: |",
    "          df -h /",
    '          du -sh "$CARGO_TARGET_DIR" 2>/dev/null || true',
    '          rm -rf -- "$CARGO_TARGET_DIR"',
    '          test ! -e "$CARGO_TARGET_DIR"',
    "          df -h /",
]


class WorkflowError(ValueError):
    pass


def unique_block(lines: list[str], block: list[str], description: str) -> int:
    indexes = [
        index
        for index in range(len(lines) - len(block) + 1)
        if lines[index : index + len(block)] == block
    ]
    if len(indexes) != 1:
        raise WorkflowError(
            f"expected exactly one exact {description}; found {len(indexes)}"
        )
    return indexes[0]


def validate(lines: list[str]) -> None:
    gate = unique_block(lines, GATE_BLOCK, "Gate R build block")
    gate_clean = unique_block(lines, GATE_CLEAN_BLOCK, "Gate R cleanup block")
    repository = unique_block(lines, REPOSITORY_BLOCK, "repository build block")
    repository_clean = unique_block(
        lines,
        REPOSITORY_CLEAN_BLOCK,
        "repository cleanup block",
    )
    if not gate < gate_clean < repository < repository_clean:
        raise WorkflowError(
            "CI build and cleanup blocks must be ordered Gate R, Gate R cleanup, "
            "repository checks, repository cleanup"
        )


def main() -> int:
    workflow = Path(
        os.environ.get("ACCESS_RUNTIME_CI_WORKFLOW", ROOT / ".github/workflows/ci.yml")
    )
    try:
        validate(workflow.read_text(encoding="utf-8").splitlines())
    except (OSError, UnicodeError, WorkflowError) as error:
        print(f"CI build-directory check failed: {error}", file=sys.stderr)
        return 1
    print("CI build-directory check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
