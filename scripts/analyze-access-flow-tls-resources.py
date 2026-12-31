#!/usr/bin/env python3
"""Validate the RT02 release TLS resource-measurement evidence."""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


CONTRACT_VERSION = "4"
LOADS = (0, 32, 128)
REPETITIONS = (1, 2, 3)
U64_MAX = (1 << 64) - 1
RSS_MARGIN_BYTES = 64 * 1024
CONTROL_FD_TRANSIENT_DELTA_CEILING = 1
MIN_BINDING_PHASE_SAMPLES = 20
MIN_BASELINE_PHASE_SAMPLES = 5

MANIFEST_FIELDS = (
    "contract_version",
    "runtime_commit",
    "runtime_tree",
    "cargo_lock_sha256",
    "binary_sha256",
    "runner_sha256",
    "analyzer_sha256",
    "profile",
    "loads",
    "repetitions",
    "rss_unit",
    "phase_descriptor_semantics",
    "minimum_binding_phase_samples",
    "minimum_baseline_phase_samples",
    "binding_fd_population_semantics",
    "proc_task_semantics",
    "logical_task_semantics",
    "harness_task_semantics",
    "analytic_task_semantics",
    "known_buffer_semantics",
    "analytic_tls_byte_semantics",
    "fd_partition_semantics",
    "adapter_fd_semantics",
    "control_fd_transient_delta_ceiling",
    "configured_max_channels",
    "client_active_delta_bytes",
    "server_active_delta_bytes",
    "analytic_active_delta_bytes",
    "analytic_fd_delta",
    "client_connecting_delta_bytes",
    "server_connecting_delta_bytes",
    "analytic_connecting_delta_bytes",
    "analytic_owned_task_delta",
    "analytic_permit_delta",
    "analytic_known_buffer_delta_bytes",
    "projected_fd_ceiling",
    "projected_owned_task_ceiling",
    "projected_permit_ceiling",
    "projected_analytic_tls_ceiling_bytes",
    "projected_known_buffer_ceiling_bytes",
)

MATRIX_FIELDS = (
    "load",
    "repetition",
    "exit_code",
    "max_rss_bytes",
    "peak_proc_rss_bytes",
    "peak_active_proc_rss_bytes",
    "peak_client_connecting_proc_rss_bytes",
    "peak_server_connecting_proc_rss_bytes",
    "baseline_fd_count",
    "peak_fd_count",
    "post_drain_fd_count",
    "baseline_control_fd_count",
    "peak_control_fd_count",
    "post_drain_control_fd_count",
    "baseline_non_control_fd_count",
    "peak_non_control_fd_count",
    "post_drain_non_control_fd_count",
    "baseline_kernel_threads",
    "peak_kernel_threads",
    "post_drain_kernel_threads",
    "baseline_owned_tasks",
    "peak_owned_tasks",
    "post_drain_owned_tasks",
    "baseline_harness_tasks",
    "peak_harness_tasks",
    "post_drain_harness_tasks",
    "baseline_held_permits",
    "peak_held_permits",
    "post_drain_held_permits",
    "baseline_known_buffer_bytes",
    "peak_known_buffer_bytes",
    "post_drain_known_buffer_bytes",
    "client_active_delta_bytes",
    "server_active_delta_bytes",
    "analytic_active_delta_bytes",
    "analytic_fd_delta",
    "client_connecting_delta_bytes",
    "server_connecting_delta_bytes",
    "analytic_connecting_delta_bytes",
    "analytic_owned_task_delta",
    "analytic_permit_delta",
    "analytic_known_buffer_delta_bytes",
    "projected_fd_ceiling",
    "projected_owned_task_ceiling",
    "projected_permit_ceiling",
    "projected_analytic_tls_ceiling_bytes",
    "projected_known_buffer_ceiling_bytes",
)

PHASE_DESCRIPTOR_COUNT_FIELDS = (
    "connecting_channels",
    "active_channels",
    "client_connecting_channels",
    "server_connecting_channels",
    "client_active_channels",
    "server_active_channels",
    "adapter_owned_tasks",
    "harness_owned_tasks",
    "harness_peer_socket_count",
    "held_permits",
    "known_buffer_bytes",
)

PROC_FIELDS = (
    "monotonic_ns",
    "phase_epoch",
    "phase",
    *PHASE_DESCRIPTOR_COUNT_FIELDS,
    "vm_rss_bytes",
    "vm_hwm_bytes",
    "fd_count",
    "control_fd_count",
    "non_control_fd_count",
    "kernel_thread_count",
    "statm_resident_bytes",
)

LOGICAL_FIELDS = (
    "monotonic_ns",
    "phase_epoch",
    "phase",
    *PHASE_DESCRIPTOR_COUNT_FIELDS,
    "client_active_delta_bytes",
    "server_active_delta_bytes",
    "analytic_active_delta_bytes",
    "analytic_fd_delta",
    "client_connecting_delta_bytes",
    "server_connecting_delta_bytes",
    "analytic_connecting_delta_bytes",
    "analytic_owned_task_delta",
    "analytic_permit_delta",
    "analytic_known_buffer_delta_bytes",
    "projected_fd_ceiling",
    "projected_owned_task_ceiling",
    "projected_permit_ceiling",
    "projected_analytic_tls_ceiling_bytes",
    "projected_known_buffer_ceiling_bytes",
)

PROJECTION_FIELDS = (
    "client_active_delta_bytes",
    "server_active_delta_bytes",
    "analytic_active_delta_bytes",
    "analytic_fd_delta",
    "client_connecting_delta_bytes",
    "server_connecting_delta_bytes",
    "analytic_connecting_delta_bytes",
    "analytic_owned_task_delta",
    "analytic_permit_delta",
    "analytic_known_buffer_delta_bytes",
    "projected_fd_ceiling",
    "projected_owned_task_ceiling",
    "projected_permit_ceiling",
    "projected_analytic_tls_ceiling_bytes",
    "projected_known_buffer_ceiling_bytes",
)

RAW_PROC_MARKERS = (
    "===== phase=",
    "[status]",
    "VmRSS:",
    "VmHWM:",
    "Threads:",
    "[statm]",
    "[smaps_rollup]",
    "Rss:",
)

HEX_40 = re.compile(r"^[0-9a-f]{40}$")
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
TIME_MAX_RSS = re.compile(r"^\s*Maximum resident set size \(kbytes\):\s*(\d+)\s*$")


class EvidenceError(ValueError):
    """The measurement evidence does not satisfy the contract."""


@dataclass(frozen=True)
class RunSummary:
    """Values derived independently from one run's raw evidence."""

    load: int
    repetition: int
    exit_code: int
    max_rss_bytes: int
    peak_proc_rss_bytes: int
    peak_active_proc_rss_bytes: int
    peak_client_connecting_proc_rss_bytes: int
    peak_server_connecting_proc_rss_bytes: int
    baseline_fd_count: int
    peak_fd_count: int
    post_drain_fd_count: int
    baseline_control_fd_count: int
    peak_control_fd_count: int
    post_drain_control_fd_count: int
    baseline_non_control_fd_count: int
    peak_non_control_fd_count: int
    post_drain_non_control_fd_count: int
    baseline_kernel_threads: int
    peak_kernel_threads: int
    post_drain_kernel_threads: int
    baseline_owned_tasks: int
    peak_owned_tasks: int
    post_drain_owned_tasks: int
    baseline_harness_tasks: int
    peak_harness_tasks: int
    post_drain_harness_tasks: int
    baseline_held_permits: int
    peak_held_permits: int
    post_drain_held_permits: int
    baseline_known_buffer_bytes: int
    peak_known_buffer_bytes: int
    post_drain_known_buffer_bytes: int
    projections: tuple[int, ...]

    def matrix_values(self) -> tuple[int, ...]:
        """Return values in exact matrix-column order."""
        return (
            self.load,
            self.repetition,
            self.exit_code,
            self.max_rss_bytes,
            self.peak_proc_rss_bytes,
            self.peak_active_proc_rss_bytes,
            self.peak_client_connecting_proc_rss_bytes,
            self.peak_server_connecting_proc_rss_bytes,
            self.baseline_fd_count,
            self.peak_fd_count,
            self.post_drain_fd_count,
            self.baseline_control_fd_count,
            self.peak_control_fd_count,
            self.post_drain_control_fd_count,
            self.baseline_non_control_fd_count,
            self.peak_non_control_fd_count,
            self.post_drain_non_control_fd_count,
            self.baseline_kernel_threads,
            self.peak_kernel_threads,
            self.post_drain_kernel_threads,
            self.baseline_owned_tasks,
            self.peak_owned_tasks,
            self.post_drain_owned_tasks,
            self.baseline_harness_tasks,
            self.peak_harness_tasks,
            self.post_drain_harness_tasks,
            self.baseline_held_permits,
            self.peak_held_permits,
            self.post_drain_held_permits,
            self.baseline_known_buffer_bytes,
            self.peak_known_buffer_bytes,
            self.post_drain_known_buffer_bytes,
            *self.projections,
        )


def checked_u64(raw: str, description: str) -> int:
    """Parse one canonical decimal unsigned 64-bit integer."""
    if not raw or not raw.isascii() or not raw.isdigit():
        raise EvidenceError(f"{description} is not a canonical byte/count integer")
    if len(raw) > 1 and raw.startswith("0"):
        raise EvidenceError(f"{description} has a noncanonical leading zero")
    value = int(raw)
    if value > U64_MAX:
        raise EvidenceError(f"{description} exceeds unsigned 64-bit range")
    return value


def checked_add(left: int, right: int, description: str) -> int:
    value = left + right
    if value > U64_MAX:
        raise EvidenceError(f"{description} overflows unsigned 64-bit range")
    return value


def checked_mul(left: int, right: int, description: str) -> int:
    value = left * right
    if value > U64_MAX:
        raise EvidenceError(f"{description} overflows unsigned 64-bit range")
    return value


def ceil_div(numerator: int, denominator: int) -> int:
    if denominator <= 0:
        raise EvidenceError("slope denominator must be positive")
    return (numerator + denominator - 1) // denominator


def read_text(path: Path) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            raise EvidenceError(f"required regular evidence file is missing: {path}")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise EvidenceError(f"cannot read evidence file {path}: {error}") from error


def read_manifest(root: Path) -> dict[str, str]:
    rows = read_text(root / "manifest.tsv").splitlines()
    manifest: dict[str, str] = {}
    for line_number, line in enumerate(rows, start=1):
        parts = line.split("\t")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise EvidenceError(f"manifest.tsv:{line_number} is not key-tab-value")
        key, value = parts
        if key in manifest:
            raise EvidenceError(f"manifest.tsv duplicates key {key}")
        manifest[key] = value
    if tuple(manifest) != MANIFEST_FIELDS:
        raise EvidenceError("manifest.tsv fields or order do not match the contract")
    if manifest["contract_version"] != CONTRACT_VERSION:
        raise EvidenceError("unsupported measurement contract version")
    if not HEX_40.fullmatch(manifest["runtime_commit"]):
        raise EvidenceError("runtime_commit is not a full lowercase Git object ID")
    if not HEX_40.fullmatch(manifest["runtime_tree"]):
        raise EvidenceError("runtime_tree is not a full lowercase Git object ID")
    for field in (
        "cargo_lock_sha256",
        "binary_sha256",
        "runner_sha256",
        "analyzer_sha256",
    ):
        if not HEX_64.fullmatch(manifest[field]):
            raise EvidenceError(f"{field} is not a lowercase SHA-256 digest")
    expected_literals = {
        "profile": "release",
        "loads": "0,32,128",
        "repetitions": "3",
        "rss_unit": "bytes",
        "phase_descriptor_semantics": "atomic_epoch_phase_logical_counts",
        "minimum_binding_phase_samples": str(MIN_BINDING_PHASE_SAMPLES),
        "minimum_baseline_phase_samples": str(MIN_BASELINE_PHASE_SAMPLES),
        "binding_fd_population_semantics": (
            "exact_logical_non_control_delta_over_idle_listener_baseline"
        ),
        "proc_task_semantics": "kernel_threads",
        "logical_task_semantics": "adapter_owned_async_tasks",
        "harness_task_semantics": "caller_spawned_setup_tasks",
        "analytic_task_semantics": "caller_required_polling_tasks",
        "known_buffer_semantics": "explicit_adapter_application_buffers",
        "analytic_tls_byte_semantics": "private_tls_and_adapter_projection_bytes",
        "fd_partition_semantics": "proc_symlink_target_under_control_dir",
        "adapter_fd_semantics": "non_control_fd_increment_over_baseline",
        "control_fd_transient_delta_ceiling": str(
            CONTROL_FD_TRANSIENT_DELTA_CEILING
        ),
        "configured_max_channels": "128",
    }
    for field, expected in expected_literals.items():
        if manifest[field] != expected:
            raise EvidenceError(f"{field} must be exactly {expected!r}")
    projections = {
        field: checked_u64(manifest[field], f"manifest {field}")
        for field in PROJECTION_FIELDS
    }
    active_sum = checked_add(
        projections["client_active_delta_bytes"],
        projections["server_active_delta_bytes"],
        "analytic active delta",
    )
    if active_sum != projections["analytic_active_delta_bytes"]:
        raise EvidenceError(
            "analytic_active_delta_bytes is not the checked client/server sum"
        )
    connecting_sum = checked_add(
        projections["client_connecting_delta_bytes"],
        projections["server_connecting_delta_bytes"],
        "analytic connecting delta",
    )
    if connecting_sum != projections["analytic_connecting_delta_bytes"]:
        raise EvidenceError(
            "analytic_connecting_delta_bytes is not the checked client/server sum"
        )
    zero_fields = {
        "analytic_known_buffer_delta_bytes",
        "projected_known_buffer_ceiling_bytes",
    }
    for field in PROJECTION_FIELDS:
        if field in zero_fields:
            if projections[field] != 0:
                raise EvidenceError(f"manifest {field} must be exactly zero")
            continue
        if projections[field] == 0:
            raise EvidenceError(f"manifest {field} must be nonzero")
    return manifest


def read_tsv(path: Path, expected_fields: tuple[str, ...]) -> list[dict[str, str]]:
    text = read_text(path)
    reader = csv.DictReader(text.splitlines(), delimiter="\t")
    if tuple(reader.fieldnames or ()) != expected_fields:
        raise EvidenceError(f"{path.name} header does not match the contract")
    rows = list(reader)
    if not rows:
        raise EvidenceError(f"{path.name} contains no data rows")
    for row_number, row in enumerate(rows, start=2):
        if None in row or any(value is None or value == "" for value in row.values()):
            raise EvidenceError(f"{path.name}:{row_number} contains an empty or extra field")
    return rows


def parse_time(path: Path) -> int:
    matches = [
        TIME_MAX_RSS.fullmatch(line)
        for line in read_text(path).splitlines()
        if TIME_MAX_RSS.fullmatch(line)
    ]
    if len(matches) != 1:
        raise EvidenceError(f"{path.name} must contain one GNU time peak RSS")
    kib = checked_u64(matches[0].group(1), f"{path.name} peak RSS KiB")
    return checked_mul(kib, 1024, f"{path.name} peak RSS byte conversion")


def numeric_row(
    row: dict[str, str],
    fields: tuple[str, ...],
    description: str,
) -> dict[str, int]:
    return {
        field: checked_u64(row[field], f"{description} {field}") for field in fields
    }


def require_monotonic(rows: list[dict[str, str]], path: Path) -> None:
    previous = -1
    for index, row in enumerate(rows, start=2):
        current = checked_u64(row["monotonic_ns"], f"{path.name}:{index} monotonic_ns")
        if current <= previous:
            raise EvidenceError(f"{path.name} timestamps are not strictly increasing")
        previous = current


def parse_run(
    root: Path,
    load: int,
    repetition: int,
    control_fd_transient_delta_ceiling: int,
) -> RunSummary:
    run_dir = root / f"load-{load:03d}"
    stem = f"run-{repetition:02d}"
    required = {
        suffix: run_dir / f"{stem}.{suffix}"
        for suffix in (
            "time-v.txt",
            "proc.tsv",
            "proc-raw.txt",
            "logical.tsv",
            "harness.txt",
            "exit.txt",
            "command.txt",
        )
    }
    exit_text = read_text(required["exit.txt"])
    if not exit_text.endswith("\n") or exit_text.count("\n") != 1:
        raise EvidenceError(f"{stem}.exit.txt must contain one newline-terminated integer")
    exit_code = checked_u64(exit_text[:-1], f"{stem} exit code")
    if exit_code != 0:
        raise EvidenceError(f"{stem} did not exit successfully")
    if not read_text(required["command.txt"]).strip():
        raise EvidenceError(f"{stem}.command.txt is empty")
    read_text(required["harness.txt"])

    max_rss_bytes = parse_time(required["time-v.txt"])

    proc_rows = read_tsv(required["proc.tsv"], PROC_FIELDS)
    require_monotonic(proc_rows, required["proc.tsv"])
    proc_numbers = [
        numeric_row(
            row,
            tuple(field for field in PROC_FIELDS if field not in {"phase"}),
            f"{stem} proc row {index}",
        )
        for index, row in enumerate(proc_rows, start=2)
    ]
    for index, row in enumerate(proc_numbers, start=2):
        partitioned = checked_add(
            row["control_fd_count"],
            row["non_control_fd_count"],
            f"{stem} proc row {index} descriptor partition",
        )
        if partitioned != row["fd_count"]:
            raise EvidenceError(
                f"{stem} proc row {index} descriptor partition does not equal total"
            )
    proc_phases = [row["phase"] for row in proc_rows]
    proc_epochs = [row["phase_epoch"] for row in proc_numbers]
    if proc_phases[0] != "idle":
        raise EvidenceError(f"{stem} first /proc sample is not idle")
    required_proc_phases = (
        "idle",
        "server_handshaking",
        "client_handshaking",
        "active",
        "drained",
    )
    for phase in required_proc_phases:
        if phase not in proc_phases:
            raise EvidenceError(f"{stem} has no {phase} /proc sample")
    for phase in ("idle", "drained"):
        sample_count = proc_phases.count(phase)
        if sample_count < MIN_BASELINE_PHASE_SAMPLES:
            raise EvidenceError(
                f"{stem} {phase} has {sample_count} stable samples; "
                f"requires at least {MIN_BASELINE_PHASE_SAMPLES}"
            )
    for phase in ("server_handshaking", "client_handshaking", "active"):
        sample_count = proc_phases.count(phase)
        if sample_count < MIN_BINDING_PHASE_SAMPLES:
            raise EvidenceError(
                f"{stem} {phase} has {sample_count} stable samples; "
                f"requires at least {MIN_BINDING_PHASE_SAMPLES}"
            )
    phase_order = {
        "idle": 0,
        "enter_server_handshaking": 1,
        "server_handshaking": 2,
        "enter_client_handshaking": 3,
        "client_handshaking": 4,
        "enter_active": 5,
        "active": 6,
        "draining": 7,
        "drained": 8,
    }
    if any(
        phase_order[current] > phase_order[following]
        for current, following in zip(proc_phases, proc_phases[1:], strict=False)
    ):
        raise EvidenceError(f"{stem} /proc phases are out of order")
    if any(
        current > following
        for current, following in zip(proc_epochs, proc_epochs[1:], strict=False)
    ):
        raise EvidenceError(f"{stem} /proc phase epochs are out of order")
    if proc_phases[-1] != "drained":
        raise EvidenceError(f"{stem} final /proc sample is not drained")
    current_proc_rss = [
        max(row["vm_rss_bytes"], row["statm_resident_bytes"])
        for row in proc_numbers
    ]
    peak_proc_rss = max(current_proc_rss)

    def peak_phase_rss(phase: str) -> int:
        values = [
            rss
            for rss, observed_phase in zip(
                current_proc_rss, proc_phases, strict=True
            )
            if observed_phase == phase
        ]
        if not values:
            raise EvidenceError(f"{stem} has no {phase} RSS sample")
        return max(values)

    peak_active_proc_rss = peak_phase_rss("active")
    peak_client_connecting_proc_rss = peak_phase_rss("client_handshaking")
    peak_server_connecting_proc_rss = peak_phase_rss("server_handshaking")
    baseline_fd = proc_numbers[0]["fd_count"]
    peak_fd = max(row["fd_count"] for row in proc_numbers)
    post_fd = proc_numbers[-1]["fd_count"]
    baseline_control_fd = proc_numbers[0]["control_fd_count"]
    peak_control_fd = max(row["control_fd_count"] for row in proc_numbers)
    post_control_fd = proc_numbers[-1]["control_fd_count"]
    baseline_non_control_fd = proc_numbers[0]["non_control_fd_count"]
    peak_non_control_fd = max(row["non_control_fd_count"] for row in proc_numbers)
    post_non_control_fd = proc_numbers[-1]["non_control_fd_count"]
    baseline_threads = proc_numbers[0]["kernel_thread_count"]
    peak_threads = max(row["kernel_thread_count"] for row in proc_numbers)
    post_threads = proc_numbers[-1]["kernel_thread_count"]

    raw_proc = read_text(required["proc-raw.txt"])
    for marker in RAW_PROC_MARKERS:
        if marker not in raw_proc:
            raise EvidenceError(f"{stem}.proc-raw.txt is missing marker {marker!r}")
    for phase in required_proc_phases:
        if f"phase={phase} " not in raw_proc:
            raise EvidenceError(
                f"{stem}.proc-raw.txt is missing phase transcript {phase!r}"
            )

    logical_rows = read_tsv(required["logical.tsv"], LOGICAL_FIELDS)
    require_monotonic(logical_rows, required["logical.tsv"])
    logical_numbers = [
        numeric_row(
            row,
            tuple(field for field in LOGICAL_FIELDS if field not in {"phase"}),
            f"{stem} logical row {index}",
        )
        for index, row in enumerate(logical_rows, start=2)
    ]
    logical_phases = [row["phase"] for row in logical_rows]
    expected_logical_phases = [
        "idle",
        "enter_server_handshaking",
        "server_handshaking",
        "enter_client_handshaking",
        "client_handshaking",
        "enter_active",
        "active",
        "draining",
        "drained",
    ]
    if logical_phases != expected_logical_phases:
        raise EvidenceError(
            f"{stem} logical phases do not prove both concurrent handshake barriers"
        )
    logical_epochs = [row["phase_epoch"] for row in logical_numbers]
    if logical_epochs != list(range(1, len(expected_logical_phases) + 1)):
        raise EvidenceError(
            f"{stem} logical phase epochs are not contiguous and strictly increasing"
        )
    by_phase = dict(zip(logical_phases, logical_numbers, strict=True))
    by_epoch = {
        row["phase_epoch"]: (phase, row)
        for phase, row in zip(logical_phases, logical_numbers, strict=True)
    }
    for index, (phase, numbers) in enumerate(
        zip(proc_phases, proc_numbers, strict=True), start=2
    ):
        logical = by_epoch.get(numbers["phase_epoch"])
        if logical is None:
            raise EvidenceError(
                f"{stem} proc row {index} names an unknown phase epoch"
            )
        logical_phase, logical_numbers_for_epoch = logical
        if phase != logical_phase or any(
            numbers[field] != logical_numbers_for_epoch[field]
            for field in PHASE_DESCRIPTOR_COUNT_FIELDS
        ):
            raise EvidenceError(
                f"{stem} proc row {index} phase descriptor does not match logical evidence"
            )
    channel_fields = (
        "connecting_channels",
        "active_channels",
        "client_connecting_channels",
        "server_connecting_channels",
        "client_active_channels",
        "server_active_channels",
    )
    for phase in ("idle", "drained"):
        if any(by_phase[phase][field] != 0 for field in channel_fields):
            raise EvidenceError(f"{stem} {phase} with a channel still retained")
    server_handshaking = by_phase["server_handshaking"]
    if (
        server_handshaking["connecting_channels"] != load
        or server_handshaking["client_connecting_channels"] != 0
        or server_handshaking["server_connecting_channels"] != load
        or server_handshaking["active_channels"] != 0
    ):
        raise EvidenceError(
            f"{stem} never proves exactly {load} concurrent server handshakes"
        )
    client_handshaking = by_phase["client_handshaking"]
    if (
        client_handshaking["connecting_channels"] != load
        or client_handshaking["client_connecting_channels"] != load
        or client_handshaking["server_connecting_channels"] != 0
        or client_handshaking["active_channels"] != 0
    ):
        raise EvidenceError(
            f"{stem} never proves exactly {load} concurrent client handshakes"
        )
    active = by_phase["active"]
    if (
        active["connecting_channels"] != 0
        or active["active_channels"] != load
        or active["client_active_channels"] != load
        or active["server_active_channels"] != load
    ):
        raise EvidenceError(f"{stem} never proves exactly {load} active channels")
    transition_origins = (
        ("enter_server_handshaking", "idle"),
        ("enter_client_handshaking", "server_handshaking"),
        ("enter_active", "client_handshaking"),
        ("draining", "active"),
    )
    for transition, origin in transition_origins:
        if any(
            by_phase[transition][field] != by_phase[origin][field]
            for field in PHASE_DESCRIPTOR_COUNT_FIELDS
        ):
            raise EvidenceError(
                f"{stem} {transition} descriptor does not begin from {origin}"
            )
    if any(row["adapter_owned_tasks"] != 0 for row in logical_numbers):
        raise EvidenceError(f"{stem} adapter unexpectedly reports spawned task ownership")
    expected_harness_tasks = {
        "idle": 0,
        "server_handshaking": load,
        "client_handshaking": load,
        "active": 0,
        "drained": 0,
    }
    for phase, expected in expected_harness_tasks.items():
        if by_phase[phase]["harness_owned_tasks"] != expected:
            raise EvidenceError(
                f"{stem} {phase} caller task count does not equal {expected}"
            )
    expected_harness_peer_sockets = {
        "idle": 0,
        "server_handshaking": load,
        "client_handshaking": 0,
        "active": 0,
        "drained": 0,
    }
    for phase, expected in expected_harness_peer_sockets.items():
        if by_phase[phase]["harness_peer_socket_count"] != expected:
            raise EvidenceError(
                f"{stem} {phase} harness peer socket count does not equal {expected}"
            )

    projection_tuples = {
        tuple(numbers[field] for field in PROJECTION_FIELDS)
        for numbers in logical_numbers
    }
    if len(projection_tuples) != 1:
        raise EvidenceError(f"{stem} changed its analytic projection during the run")
    projections = projection_tuples.pop()
    projection = dict(zip(PROJECTION_FIELDS, projections, strict=True))
    if checked_add(
        projection["client_active_delta_bytes"],
        projection["server_active_delta_bytes"],
        f"{stem} active projection",
    ) != projection["analytic_active_delta_bytes"]:
        raise EvidenceError(f"{stem} active projection is not the client/server sum")
    if checked_add(
        projection["client_connecting_delta_bytes"],
        projection["server_connecting_delta_bytes"],
        f"{stem} connecting projection",
    ) != projection["analytic_connecting_delta_bytes"]:
        raise EvidenceError(f"{stem} connecting projection is not the client/server sum")

    baseline_resource_fields = (
        "non_control_fd_count",
        "kernel_thread_count",
    )
    baseline_resources = tuple(
        proc_numbers[0][field] for field in baseline_resource_fields
    )
    for phase in ("idle", "drained"):
        for row in (
            numbers
            for observed_phase, numbers in zip(
                proc_phases, proc_numbers, strict=True
            )
            if observed_phase == phase
        ):
            if tuple(row[field] for field in baseline_resource_fields) != baseline_resources:
                raise EvidenceError(
                    f"{stem} {phase} resource population differs from the "
                    "first stable idle non-control/thread baseline"
                )
    for phase in ("server_handshaking", "client_handshaking", "active"):
        descriptor = by_phase[phase]
        expected_non_control_delta = checked_add(
            checked_add(
                descriptor["client_connecting_channels"],
                descriptor["server_connecting_channels"],
                f"{stem} {phase} connecting descriptor population",
            ),
            checked_add(
                checked_add(
                    descriptor["client_active_channels"],
                    descriptor["server_active_channels"],
                    f"{stem} {phase} active descriptor population",
                ),
                descriptor["harness_peer_socket_count"],
                f"{stem} {phase} harness descriptor population",
            ),
            f"{stem} {phase} binding descriptor population",
        )
        expected_binding_non_control = checked_add(
            baseline_non_control_fd,
            expected_non_control_delta,
            f"{stem} {phase} binding non-control descriptor population",
        )
        for row in (
            numbers
            for observed_phase, numbers in zip(
                proc_phases, proc_numbers, strict=True
            )
            if observed_phase == phase
        ):
            if row["non_control_fd_count"] != expected_binding_non_control:
                raise EvidenceError(
                    f"{stem} {phase} non-control descriptor population "
                    f"{row['non_control_fd_count']} does not equal idle listener "
                    f"baseline {baseline_non_control_fd} plus logical delta "
                    f"{expected_non_control_delta}"
                )

    baseline_logical = logical_numbers[0]
    post_logical = logical_numbers[-1]
    peak_owned_tasks = max(row["adapter_owned_tasks"] for row in logical_numbers)
    peak_harness_tasks = max(row["harness_owned_tasks"] for row in logical_numbers)
    peak_permits = max(row["held_permits"] for row in logical_numbers)
    peak_buffers = max(row["known_buffer_bytes"] for row in logical_numbers)
    summary = RunSummary(
        load=load,
        repetition=repetition,
        exit_code=exit_code,
        max_rss_bytes=max_rss_bytes,
        peak_proc_rss_bytes=peak_proc_rss,
        peak_active_proc_rss_bytes=peak_active_proc_rss,
        peak_client_connecting_proc_rss_bytes=peak_client_connecting_proc_rss,
        peak_server_connecting_proc_rss_bytes=peak_server_connecting_proc_rss,
        baseline_fd_count=baseline_fd,
        peak_fd_count=peak_fd,
        post_drain_fd_count=post_fd,
        baseline_control_fd_count=baseline_control_fd,
        peak_control_fd_count=peak_control_fd,
        post_drain_control_fd_count=post_control_fd,
        baseline_non_control_fd_count=baseline_non_control_fd,
        peak_non_control_fd_count=peak_non_control_fd,
        post_drain_non_control_fd_count=post_non_control_fd,
        baseline_kernel_threads=baseline_threads,
        peak_kernel_threads=peak_threads,
        post_drain_kernel_threads=post_threads,
        baseline_owned_tasks=baseline_logical["adapter_owned_tasks"],
        peak_owned_tasks=peak_owned_tasks,
        post_drain_owned_tasks=post_logical["adapter_owned_tasks"],
        baseline_harness_tasks=baseline_logical["harness_owned_tasks"],
        peak_harness_tasks=peak_harness_tasks,
        post_drain_harness_tasks=post_logical["harness_owned_tasks"],
        baseline_held_permits=baseline_logical["held_permits"],
        peak_held_permits=peak_permits,
        post_drain_held_permits=post_logical["held_permits"],
        baseline_known_buffer_bytes=baseline_logical["known_buffer_bytes"],
        peak_known_buffer_bytes=peak_buffers,
        post_drain_known_buffer_bytes=post_logical["known_buffer_bytes"],
        projections=projections,
    )
    validate_run_resources(summary, control_fd_transient_delta_ceiling)
    return summary


def validate_run_resources(
    run: RunSummary,
    control_fd_transient_delta_ceiling: int,
) -> None:
    projection = dict(zip(PROJECTION_FIELDS, run.projections, strict=True))
    if run.post_drain_fd_count != run.baseline_fd_count:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked file descriptors"
        )
    if run.post_drain_control_fd_count != run.baseline_control_fd_count:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked control file descriptors"
        )
    if run.post_drain_non_control_fd_count != run.baseline_non_control_fd_count:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked non-control file descriptors"
        )
    if run.post_drain_kernel_threads != run.baseline_kernel_threads:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked kernel threads"
        )
    if run.post_drain_owned_tasks != run.baseline_owned_tasks:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked adapter tasks"
        )
    if run.baseline_harness_tasks != 0 or run.post_drain_harness_tasks != 0:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked caller tasks"
        )
    if run.peak_harness_tasks != run.load:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} peak caller tasks "
            f"{run.peak_harness_tasks} does not equal load"
        )
    if run.post_drain_held_permits != run.baseline_held_permits:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked permits"
        )
    if run.post_drain_known_buffer_bytes != run.baseline_known_buffer_bytes:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} leaked known buffers"
        )
    if (
        run.baseline_known_buffer_bytes != 0
        or run.peak_known_buffer_bytes != 0
        or run.post_drain_known_buffer_bytes != 0
    ):
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} reported an "
            "undeclared explicit application buffer"
        )
    ceiling_checks = (
        (
            "non-control file descriptors",
            run.peak_non_control_fd_count,
            projection["projected_fd_ceiling"],
        ),
        (
            "caller-required tasks",
            run.peak_harness_tasks,
            projection["projected_owned_task_ceiling"],
        ),
        ("permits", run.peak_held_permits, projection["projected_permit_ceiling"]),
        (
            "known buffers",
            run.peak_known_buffer_bytes,
            projection["projected_known_buffer_ceiling_bytes"],
        ),
    )
    for description, observed, ceiling in ceiling_checks:
        if observed > ceiling:
            raise EvidenceError(
                f"load {run.load} repetition {run.repetition} peak {description} "
                f"{observed} exceeds projection {ceiling}"
            )
    observed_control_fd_delta = (
        run.peak_control_fd_count - run.baseline_control_fd_count
    )
    if observed_control_fd_delta < 0:
        raise EvidenceError("peak control file descriptors are below their baseline")
    if observed_control_fd_delta > control_fd_transient_delta_ceiling:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} transient control file "
            f"descriptor delta {observed_control_fd_delta} exceeds ceiling "
            f"{control_fd_transient_delta_ceiling}"
        )
    observed_adapter_fd_delta = (
        run.peak_non_control_fd_count - run.baseline_non_control_fd_count
    )
    if observed_adapter_fd_delta < 0:
        raise EvidenceError("peak non-control file descriptors are below their baseline")
    adapter_fd_allowance = checked_mul(
        run.load,
        projection["analytic_fd_delta"],
        "adapter file descriptor incremental projection",
    )
    if observed_adapter_fd_delta > adapter_fd_allowance:
        raise EvidenceError(
            f"load {run.load} repetition {run.repetition} incremental non-control "
            f"file descriptors {observed_adapter_fd_delta} exceeds adapter projection "
            f"{adapter_fd_allowance}"
        )
    incremental_checks = (
        (
            "caller-required tasks",
            run.peak_harness_tasks - run.baseline_harness_tasks,
            projection["analytic_owned_task_delta"],
        ),
        (
            "permits",
            run.peak_held_permits - run.baseline_held_permits,
            projection["analytic_permit_delta"],
        ),
        (
            "known buffers",
            run.peak_known_buffer_bytes - run.baseline_known_buffer_bytes,
            projection["analytic_known_buffer_delta_bytes"],
        ),
    )
    for description, observed, delta in incremental_checks:
        if observed < 0:
            raise EvidenceError(f"peak {description} is below its baseline")
        allowed = checked_mul(run.load, delta, f"{description} incremental projection")
        if observed > allowed:
            raise EvidenceError(
                f"load {run.load} repetition {run.repetition} incremental "
                f"{description} {observed} exceeds projection {allowed}"
            )


def read_matrix(root: Path) -> dict[tuple[int, int], tuple[int, ...]]:
    rows = read_tsv(root / "matrix.tsv", MATRIX_FIELDS)
    matrix: dict[tuple[int, int], tuple[int, ...]] = {}
    for row_number, row in enumerate(rows, start=2):
        values = tuple(
            checked_u64(row[field], f"matrix.tsv:{row_number} {field}")
            for field in MATRIX_FIELDS
        )
        key = (values[0], values[1])
        if key in matrix:
            raise EvidenceError(f"matrix.tsv duplicates load/repetition {key}")
        matrix[key] = values
    expected = {(load, repetition) for load in LOADS for repetition in REPETITIONS}
    if set(matrix) != expected:
        raise EvidenceError("matrix.tsv is not exactly the 0/32/128 by three matrix")
    return matrix


def validate_manifest_projections(
    manifest: dict[str, str],
    summaries: list[RunSummary],
) -> tuple[int, ...]:
    expected = tuple(
        checked_u64(manifest[field], f"manifest {field}") for field in PROJECTION_FIELDS
    )
    for run in summaries:
        if run.projections != expected:
            raise EvidenceError(
                f"load {run.load} repetition {run.repetition} projection differs "
                "from manifest.tsv"
            )
    return expected


@dataclass(frozen=True)
class PhaseSlope:
    """Binding load-correlated RSS slope for one measured adapter phase."""

    slope_0_32: int
    slope_32_128: int
    slope_0_128: int
    largest: int
    required_projection: int
    worst_intra_load_spread: int
    minimum_adjacent_signal: int


def calculate_phase_slope(
    summaries: list[RunSummary],
    *,
    description: str,
    value: Callable[[RunSummary], int],
) -> PhaseSlope:
    rss_by_load = {
        load: [value(run) for run in summaries if run.load == load]
        for load in LOADS
    }
    ranges = {
        load: (min(rss_by_load[load]), max(rss_by_load[load])) for load in LOADS
    }
    spreads = {
        load: maximum - minimum
        for load, (minimum, maximum) in ranges.items()
    }
    worst_spread = max(spreads.values())
    adjacent_signals = []
    for low, high in zip(LOADS, LOADS[1:], strict=False):
        low_maximum = ranges[low][1]
        high_minimum = ranges[high][0]
        if high_minimum <= low_maximum:
            raise EvidenceError(
                f"{description} RSS is not strictly monotonic across loads "
                f"{low} and {high}"
            )
        adjacent_signals.append(high_minimum - low_maximum)
    minimum_signal = min(adjacent_signals)
    if minimum_signal <= worst_spread:
        raise EvidenceError(
            f"{description} RSS load signal {minimum_signal} does not exceed "
            f"worst intra-load spread {worst_spread}"
        )

    def slope(low: int, high: int) -> int:
        delta = max(0, max(rss_by_load[high]) - min(rss_by_load[low]))
        return ceil_div(delta, high - low)

    slope_0_32 = slope(0, 32)
    slope_32_128 = slope(32, 128)
    slope_0_128 = slope(0, 128)
    largest = max(slope_0_32, slope_32_128, slope_0_128)
    required = checked_add(
        checked_mul(2, largest, "twice RSS slope"),
        RSS_MARGIN_BYTES,
        "RSS slope safety margin",
    )
    return PhaseSlope(
        slope_0_32=slope_0_32,
        slope_32_128=slope_32_128,
        slope_0_128=slope_0_128,
        largest=largest,
        required_projection=required,
        worst_intra_load_spread=worst_spread,
        minimum_adjacent_signal=minimum_signal,
    )


def validate_digests(root: Path) -> None:
    checksum_path = root / "SHA256SUMS"
    lines = read_text(checksum_path).splitlines()
    symlinks = [path for path in root.rglob("*") if path.is_symlink()]
    if symlinks:
        raise EvidenceError("measurement evidence must not contain symbolic links")
    expected_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path != checksum_path
    }
    recorded: dict[str, str] = {}
    for line_number, line in enumerate(lines, start=1):
        if len(line) < 67 or line[64:66] != "  ":
            raise EvidenceError(f"SHA256SUMS:{line_number} has invalid syntax")
        digest, relative = line[:64], line[66:]
        if not HEX_64.fullmatch(digest):
            raise EvidenceError(f"SHA256SUMS:{line_number} has invalid digest")
        if (
            not relative
            or relative.startswith("/")
            or ".." in Path(relative).parts
            or relative in recorded
        ):
            raise EvidenceError(f"SHA256SUMS:{line_number} has invalid path")
        recorded[relative] = digest
    if set(recorded) != expected_files:
        raise EvidenceError("SHA256SUMS does not cover exactly every evidence file")
    for relative, expected in recorded.items():
        actual = hashlib.sha256((root / relative).read_bytes()).hexdigest()
        if actual != expected:
            raise EvidenceError(f"SHA-256 mismatch for {relative}")


def write_matrix(root: Path, summaries: list[RunSummary]) -> None:
    path = root / "matrix.tsv"
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output, delimiter="\t", lineterminator="\n")
        writer.writerow(MATRIX_FIELDS)
        for run in sorted(summaries, key=lambda item: (item.load, item.repetition)):
            writer.writerow(run.matrix_values())


def validate_evidence(root: Path, *, check_digests: bool) -> str:
    if root.is_symlink() or not root.is_dir():
        raise EvidenceError("evidence root must be a non-symlink directory")
    manifest = read_manifest(root)
    control_fd_transient_delta_ceiling = checked_u64(
        manifest["control_fd_transient_delta_ceiling"],
        "manifest control_fd_transient_delta_ceiling",
    )
    summaries = [
        parse_run(root, load, repetition, control_fd_transient_delta_ceiling)
        for load in LOADS
        for repetition in REPETITIONS
    ]
    projections = validate_manifest_projections(manifest, summaries)
    matrix = read_matrix(root)
    for run in summaries:
        key = (run.load, run.repetition)
        if matrix[key] != run.matrix_values():
            raise EvidenceError(f"matrix.tsv row {key} does not match raw evidence")
    active_slope = calculate_phase_slope(
        summaries,
        description="active",
        value=lambda run: run.peak_active_proc_rss_bytes,
    )
    client_connecting_slope = calculate_phase_slope(
        summaries,
        description="client-handshaking",
        value=lambda run: run.peak_client_connecting_proc_rss_bytes,
    )
    server_connecting_slope = calculate_phase_slope(
        summaries,
        description="server-handshaking",
        value=lambda run: run.peak_server_connecting_proc_rss_bytes,
    )
    process_peak_slope = calculate_phase_slope(
        summaries,
        description="process-peak",
        value=lambda run: run.peak_proc_rss_bytes,
    )
    accepted_active = projections[
        PROJECTION_FIELDS.index("analytic_active_delta_bytes")
    ]
    accepted_client_active = projections[
        PROJECTION_FIELDS.index("client_active_delta_bytes")
    ]
    accepted_server_active = projections[
        PROJECTION_FIELDS.index("server_active_delta_bytes")
    ]
    accepted_client_connecting = projections[
        PROJECTION_FIELDS.index("client_connecting_delta_bytes")
    ]
    accepted_server_connecting = projections[
        PROJECTION_FIELDS.index("server_connecting_delta_bytes")
    ]
    process_peak_projection = checked_add(
        max(accepted_client_active, accepted_client_connecting),
        max(accepted_server_active, accepted_server_connecting),
        "process peak projection envelope",
    )
    phase_projection_checks = (
        ("active", active_slope, accepted_active),
        (
            "client-handshaking",
            client_connecting_slope,
            accepted_client_connecting,
        ),
        (
            "server-handshaking",
            server_connecting_slope,
            accepted_server_connecting,
        ),
        ("process-peak", process_peak_slope, process_peak_projection),
    )
    for description, slope, accepted in phase_projection_checks:
        if accepted >= slope.required_projection:
            continue
        raise EvidenceError(
            f"analytic {description} projection {accepted} is below required "
            f"2x-slope-plus-64KiB value {slope.required_projection}"
        )
    observed_load_zero_control_fd_delta = max(
        run.peak_control_fd_count - run.baseline_control_fd_count
        for run in summaries
        if run.load == 0
    )
    if check_digests:
        validate_digests(root)
    return "\n".join(
        (
            "RT02 TLS resource measurement passed",
            "rss_slope_source=sampled_phase_peak_proc_rss_bytes",
            "phase_attribution=atomic_epoch_phase_logical_counts",
            f"minimum_binding_phase_samples={MIN_BINDING_PHASE_SAMPLES}",
            f"minimum_baseline_phase_samples={MIN_BASELINE_PHASE_SAMPLES}",
            (
                "binding_fd_population="
                "exact_logical_non_control_delta_over_idle_listener_baseline"
            ),
            "gnu_time_max_rss_semantics=diagnostic_process_lifetime_peak_nonbinding",
            f"active_slope_0_32_bytes_per_channel={active_slope.slope_0_32}",
            f"active_slope_32_128_bytes_per_channel={active_slope.slope_32_128}",
            f"active_slope_0_128_bytes_per_channel={active_slope.slope_0_128}",
            f"active_largest_slope_bytes_per_channel={active_slope.largest}",
            "active_worst_intra_load_spread_bytes="
            f"{active_slope.worst_intra_load_spread}",
            "active_minimum_adjacent_signal_bytes="
            f"{active_slope.minimum_adjacent_signal}",
            "required_active_projection_bytes_per_channel="
            f"{active_slope.required_projection}",
            "accepted_active_projection_bytes_per_channel="
            f"{accepted_active}",
            "client_connecting_largest_slope_bytes_per_channel="
            f"{client_connecting_slope.largest}",
            "client_connecting_worst_intra_load_spread_bytes="
            f"{client_connecting_slope.worst_intra_load_spread}",
            "client_connecting_minimum_adjacent_signal_bytes="
            f"{client_connecting_slope.minimum_adjacent_signal}",
            "required_client_connecting_projection_bytes_per_channel="
            f"{client_connecting_slope.required_projection}",
            "accepted_client_connecting_projection_bytes_per_channel="
            f"{accepted_client_connecting}",
            "server_connecting_largest_slope_bytes_per_channel="
            f"{server_connecting_slope.largest}",
            "server_connecting_worst_intra_load_spread_bytes="
            f"{server_connecting_slope.worst_intra_load_spread}",
            "server_connecting_minimum_adjacent_signal_bytes="
            f"{server_connecting_slope.minimum_adjacent_signal}",
            "required_server_connecting_projection_bytes_per_channel="
            f"{server_connecting_slope.required_projection}",
            "accepted_server_connecting_projection_bytes_per_channel="
            f"{accepted_server_connecting}",
            "observed_process_peak_slope_bytes_per_channel="
            f"{process_peak_slope.largest}",
            (
                "process_peak_projection_semantics="
                "max_client_active_or_connecting_plus_max_server_active_or_connecting"
            ),
            "required_process_peak_projection_bytes_per_channel="
            f"{process_peak_slope.required_projection}",
            "accepted_process_peak_projection_bytes_per_channel="
            f"{process_peak_projection}",
            "matrix=idle,32,128 x 3",
            "handshake_matrix=client-and-server-concurrent,32,128 x 3",
            "proc_task_semantics=kernel_threads",
            "logical_task_semantics=adapter_owned_async_tasks",
            "harness_task_semantics=caller_spawned_setup_tasks",
            "analytic_task_semantics=caller_required_polling_tasks",
            "known_buffer_semantics=explicit_adapter_application_buffers",
            "analytic_tls_byte_semantics=private_tls_and_adapter_projection_bytes",
            "fd_partition_semantics=proc_symlink_target_under_control_dir",
            "adapter_fd_semantics=non_control_fd_increment_over_baseline",
            "control_fd_transient_delta_ceiling="
            f"{control_fd_transient_delta_ceiling}",
            "observed_load_zero_control_fd_delta="
            f"{observed_load_zero_control_fd_delta}",
        )
    ) + "\n"


def assemble(root: Path) -> str:
    manifest = read_manifest(root)
    control_fd_transient_delta_ceiling = checked_u64(
        manifest["control_fd_transient_delta_ceiling"],
        "manifest control_fd_transient_delta_ceiling",
    )
    summaries = [
        parse_run(root, load, repetition, control_fd_transient_delta_ceiling)
        for load in LOADS
        for repetition in REPETITIONS
    ]
    validate_manifest_projections(manifest, summaries)
    write_matrix(root, summaries)
    return validate_evidence(root, check_digests=False)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("assemble", "validate"))
    parser.add_argument("evidence_dir", type=Path)
    arguments = parser.parse_args()
    try:
        if arguments.operation == "assemble":
            output = assemble(arguments.evidence_dir)
        else:
            output = validate_evidence(arguments.evidence_dir, check_digests=True)
    except (EvidenceError, OSError) as error:
        print(f"RT02 TLS resource evidence failed: {error}", file=sys.stderr)
        return 1
    print(output, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
