#!/usr/bin/env python3
"""Offline mutation tests for RT02 TLS resource evidence validation."""

from __future__ import annotations

import csv
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent.parent.parent
ANALYZER = ROOT / "scripts/analyze-access-flow-tls-resources.py"
LOADS = (0, 32, 128)
REPETITIONS = (1, 2, 3)
MIN_BINDING_PHASE_SAMPLES = 20
MIN_BASELINE_PHASE_SAMPLES = 5
PROJECTIONS = {
    "client_active_delta_bytes": 98_304,
    "server_active_delta_bytes": 114_696,
    "analytic_active_delta_bytes": 213_000,
    "analytic_fd_delta": 2,
    "client_connecting_delta_bytes": 196_608,
    "server_connecting_delta_bytes": 212_992,
    "analytic_connecting_delta_bytes": 409_600,
    "analytic_owned_task_delta": 1,
    "analytic_permit_delta": 4,
    "analytic_known_buffer_delta_bytes": 0,
    "projected_fd_ceiling": 600,
    "projected_owned_task_ceiling": 300,
    "projected_permit_ceiling": 40_000,
    "projected_analytic_tls_ceiling_bytes": 128 * 868_608 + 1_048_576,
    "projected_known_buffer_ceiling_bytes": 0,
}
LOGICAL_FIELDS = (
    "monotonic_ns",
    "phase_epoch",
    "phase",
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
    *PROJECTIONS,
)
PROC_FIELDS = (
    "monotonic_ns",
    "phase_epoch",
    "phase",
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
    "vm_rss_bytes",
    "vm_hwm_bytes",
    "fd_count",
    "control_fd_count",
    "non_control_fd_count",
    "kernel_thread_count",
    "statm_resident_bytes",
)


def write_tsv(path: Path, fields: tuple[str, ...], rows: list[dict[str, int | str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def write_run(root: Path, load: int, repetition: int) -> None:
    run_dir = root / f"load-{load:03d}"
    run_dir.mkdir(parents=True, exist_ok=True)
    stem = run_dir / f"run-{repetition:02d}"
    baseline_rss = 10 * 1024 * 1024
    peak_rss = baseline_rss + load * 32 * 1024 + repetition * 1024
    peak_rss_kib = (peak_rss + 1023) // 1024
    (stem.with_suffix(".time-v.txt")).write_text(
        "Command being timed: synthetic\n"
        f"Maximum resident set size (kbytes): {peak_rss_kib}\n"
        "Exit status: 0\n",
        encoding="utf-8",
    )
    baseline_control_fd = 1
    baseline_non_control_fd = 7
    baseline_tasks = 0
    baseline_permits = 0
    baseline_buffers = 0
    peak_control_fd = baseline_control_fd + 1
    peak_non_control_fd = (
        baseline_non_control_fd + load * PROJECTIONS["analytic_fd_delta"]
    )
    client_non_control_fd = baseline_non_control_fd + load
    peak_tasks = baseline_tasks
    peak_permits = baseline_permits + load * PROJECTIONS["analytic_permit_delta"]
    peak_buffers = baseline_buffers
    phase_counts = {
        "idle": {
            "connecting_channels": 0,
            "active_channels": 0,
            "client_connecting_channels": 0,
            "server_connecting_channels": 0,
            "client_active_channels": 0,
            "server_active_channels": 0,
            "adapter_owned_tasks": baseline_tasks,
            "harness_owned_tasks": 0,
            "harness_peer_socket_count": 0,
            "held_permits": baseline_permits,
            "known_buffer_bytes": baseline_buffers,
        },
        "server_handshaking": {
            "connecting_channels": load,
            "active_channels": 0,
            "client_connecting_channels": 0,
            "server_connecting_channels": load,
            "client_active_channels": 0,
            "server_active_channels": 0,
            "adapter_owned_tasks": peak_tasks,
            "harness_owned_tasks": load,
            "harness_peer_socket_count": load,
            "held_permits": peak_permits,
            "known_buffer_bytes": peak_buffers,
        },
        "client_handshaking": {
            "connecting_channels": load,
            "active_channels": 0,
            "client_connecting_channels": load,
            "server_connecting_channels": 0,
            "client_active_channels": 0,
            "server_active_channels": 0,
            "adapter_owned_tasks": peak_tasks,
            "harness_owned_tasks": load,
            "harness_peer_socket_count": 0,
            "held_permits": baseline_permits,
            "known_buffer_bytes": peak_buffers,
        },
        "active": {
            "connecting_channels": 0,
            "active_channels": load,
            "client_connecting_channels": 0,
            "server_connecting_channels": 0,
            "client_active_channels": load,
            "server_active_channels": load,
            "adapter_owned_tasks": peak_tasks,
            "harness_owned_tasks": 0,
            "harness_peer_socket_count": 0,
            "held_permits": peak_permits,
            "known_buffer_bytes": peak_buffers,
        },
        "drained": {
            "connecting_channels": 0,
            "active_channels": 0,
            "client_connecting_channels": 0,
            "server_connecting_channels": 0,
            "client_active_channels": 0,
            "server_active_channels": 0,
            "adapter_owned_tasks": baseline_tasks,
            "harness_owned_tasks": 0,
            "harness_peer_socket_count": 0,
            "held_permits": baseline_permits,
            "known_buffer_bytes": baseline_buffers,
        },
    }
    phase_counts["enter_server_handshaking"] = dict(phase_counts["idle"])
    phase_counts["enter_client_handshaking"] = dict(
        phase_counts["server_handshaking"]
    )
    phase_counts["enter_active"] = dict(phase_counts["client_handshaking"])
    phase_counts["draining"] = dict(phase_counts["active"])
    proc_rows = []
    monotonic_ns = 0
    for phase_epoch, phase, control_fd_count, non_control_fd_count, samples in (
        (
            1,
            "idle",
            baseline_control_fd,
            baseline_non_control_fd,
            MIN_BASELINE_PHASE_SAMPLES,
        ),
        (
            2,
            "enter_server_handshaking",
            peak_control_fd,
            baseline_non_control_fd,
            1,
        ),
        (
            3,
            "server_handshaking",
            peak_control_fd,
            peak_non_control_fd,
            MIN_BINDING_PHASE_SAMPLES + 1,
        ),
        (4, "enter_client_handshaking", peak_control_fd, peak_non_control_fd, 1),
        (
            5,
            "client_handshaking",
            peak_control_fd,
            client_non_control_fd,
            MIN_BINDING_PHASE_SAMPLES + 1,
        ),
        (6, "enter_active", peak_control_fd, client_non_control_fd, 1),
        (
            7,
            "active",
            peak_control_fd,
            peak_non_control_fd,
            MIN_BINDING_PHASE_SAMPLES + 1,
        ),
        (8, "draining", peak_control_fd, peak_non_control_fd, 1),
        (
            9,
            "drained",
            baseline_control_fd,
            baseline_non_control_fd,
            MIN_BASELINE_PHASE_SAMPLES,
        ),
    ):
        phase_rss = (
            baseline_rss
            if phase in {"idle", "drained"}
            else peak_rss
        )
        for _ in range(samples):
            monotonic_ns += 1
            proc_rows.append(
                {
                    "monotonic_ns": monotonic_ns,
                    "phase_epoch": phase_epoch,
                    "phase": phase,
                    **phase_counts[phase],
                    "vm_rss_bytes": phase_rss,
                    "vm_hwm_bytes": peak_rss if phase == "drained" else phase_rss,
                    "fd_count": control_fd_count + non_control_fd_count,
                    "control_fd_count": control_fd_count,
                    "non_control_fd_count": non_control_fd_count,
                    "kernel_thread_count": 1,
                    "statm_resident_bytes": phase_rss,
                }
            )
    write_tsv(
        stem.with_suffix(".proc.tsv"),
        PROC_FIELDS,
        proc_rows,
    )
    raw_phases = "".join(
        f"===== phase={phase} phase_epoch={phase_epoch} "
        f"monotonic_ns={phase_epoch} =====\n"
        "[status]\nVmRSS: 10240 kB\nVmHWM: 10240 kB\nThreads: 1\n"
        "[statm]\n2560 2560 0 0 0 0 0\n"
        "[smaps_rollup]\nRss: 10240 kB\n"
        for phase_epoch, phase in (
            (1, "idle"),
            (3, "server_handshaking"),
            (5, "client_handshaking"),
            (7, "active"),
            (9, "drained"),
        )
    )
    (stem.with_suffix(".proc-raw.txt")).write_text(
        raw_phases,
        encoding="utf-8",
    )
    base_projection = dict(PROJECTIONS)
    write_tsv(
        stem.with_suffix(".logical.tsv"),
        LOGICAL_FIELDS,
        [
            {
                "monotonic_ns": phase_epoch,
                "phase_epoch": phase_epoch,
                "phase": phase,
                **phase_counts[phase],
                **base_projection,
            }
            for phase_epoch, phase in enumerate(
                (
                    "idle",
                    "enter_server_handshaking",
                    "server_handshaking",
                    "enter_client_handshaking",
                    "client_handshaking",
                    "enter_active",
                    "active",
                    "draining",
                    "drained",
                ),
                start=1,
            )
        ],
    )
    (stem.with_suffix(".harness.txt")).write_text("", encoding="utf-8")
    (stem.with_suffix(".exit.txt")).write_text("0\n", encoding="utf-8")
    (stem.with_suffix(".command.txt")).write_text(
        f"tls_resource_measure --channels {load} --control-dir [evidence]\n",
        encoding="utf-8",
    )


def write_manifest(root: Path) -> None:
    fields = [
        ("contract_version", "4"),
        ("runtime_commit", "1" * 40),
        ("runtime_tree", "2" * 40),
        ("cargo_lock_sha256", "3" * 64),
        ("binary_sha256", "4" * 64),
        ("runner_sha256", "5" * 64),
        ("analyzer_sha256", "6" * 64),
        ("profile", "release"),
        ("loads", "0,32,128"),
        ("repetitions", "3"),
        ("rss_unit", "bytes"),
        ("phase_descriptor_semantics", "atomic_epoch_phase_logical_counts"),
        ("minimum_binding_phase_samples", str(MIN_BINDING_PHASE_SAMPLES)),
        ("minimum_baseline_phase_samples", str(MIN_BASELINE_PHASE_SAMPLES)),
        (
            "binding_fd_population_semantics",
            "exact_logical_non_control_delta_over_idle_listener_baseline",
        ),
        ("proc_task_semantics", "kernel_threads"),
        ("logical_task_semantics", "adapter_owned_async_tasks"),
        ("harness_task_semantics", "caller_spawned_setup_tasks"),
        ("analytic_task_semantics", "caller_required_polling_tasks"),
        ("known_buffer_semantics", "explicit_adapter_application_buffers"),
        ("analytic_tls_byte_semantics", "private_tls_and_adapter_projection_bytes"),
        ("fd_partition_semantics", "proc_symlink_target_under_control_dir"),
        ("adapter_fd_semantics", "non_control_fd_increment_over_baseline"),
        ("control_fd_transient_delta_ceiling", "1"),
        ("configured_max_channels", "128"),
        *[(key, str(value)) for key, value in PROJECTIONS.items()],
    ]
    (root / "manifest.tsv").write_text(
        "".join(f"{key}\t{value}\n" for key, value in fields),
        encoding="utf-8",
    )


def write_checksums(root: Path) -> None:
    checksum = root / "SHA256SUMS"
    files = sorted(
        path for path in root.rglob("*") if path.is_file() and path != checksum
    )
    checksum.write_text(
        "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  "
            f"{path.relative_to(root).as_posix()}\n"
            for path in files
        ),
        encoding="utf-8",
    )


def build_fixture(root: Path) -> None:
    root.mkdir(parents=True)
    write_manifest(root)
    for load in LOADS:
        for repetition in REPETITIONS:
            write_run(root, load, repetition)
    subprocess.run(
        [sys.executable, str(ANALYZER), "assemble", str(root)],
        check=True,
        capture_output=True,
        text=True,
    )
    write_checksums(root)


def run(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ANALYZER), "validate", str(root)],
        check=False,
        capture_output=True,
        text=True,
    )


def expect_failure(
    baseline: Path,
    test_root: Path,
    name: str,
    mutation: Callable[[Path], None],
    expected: str,
) -> None:
    candidate = test_root / name
    shutil.copytree(baseline, candidate)
    mutation(candidate)
    write_checksums(candidate)
    result = run(candidate)
    if result.returncode == 0:
        raise AssertionError(f"{name} mutation was accepted")
    if expected not in result.stderr:
        raise AssertionError(
            f"{name} failed for the wrong reason; expected {expected!r}; "
            f"got {result.stderr!r}"
        )


def replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise AssertionError(f"mutation input is not unique in {path}: {old!r}")
    path.write_text(text.replace(old, new), encoding="utf-8")


def replace_all(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"mutation input is missing in {path}: {old!r}")
    path.write_text(text.replace(old, new), encoding="utf-8")


def replace_tsv_field(path: Path, phase: str, field: str, value: int) -> None:
    replace_tsv_fields(path, phase, {field: value})


def replace_phase_descriptor_field(
    root: Path,
    load: int,
    repetition: int,
    phase: str,
    field: str,
    value: int,
) -> None:
    stem = root / f"load-{load:03d}/run-{repetition:02d}"
    replace_tsv_field(stem.with_suffix(".logical.tsv"), phase, field, value)
    replace_tsv_field(stem.with_suffix(".proc.tsv"), phase, field, value)
    dependent_transition = {
        "server_handshaking": "enter_client_handshaking",
        "client_handshaking": "enter_active",
        "active": "draining",
    }.get(phase)
    if dependent_transition is not None:
        replace_tsv_field(
            stem.with_suffix(".logical.tsv"),
            dependent_transition,
            field,
            value,
        )
        replace_tsv_field(
            stem.with_suffix(".proc.tsv"),
            dependent_transition,
            field,
            value,
        )


def replace_tsv_fields(path: Path, phase: str, values: dict[str, int]) -> None:
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, delimiter="\t")
        fields = tuple(reader.fieldnames or ())
        rows = list(reader)
    matches = [row for row in rows if row.get("phase") == phase]
    if not matches or any(field not in fields for field in values):
        raise AssertionError(f"cannot mutate {phase} fields in {path}")
    for row in matches:
        row.update({field: str(value) for field, value in values.items()})
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(
            output,
            fields,
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def mutate_first_phase_row(
    path: Path,
    phase: str,
    values: dict[str, int | str],
) -> None:
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, delimiter="\t")
        fields = tuple(reader.fieldnames or ())
        rows = list(reader)
    if any(field not in fields for field in values):
        raise AssertionError(f"cannot mutate unknown fields in {path}")
    row = next((row for row in rows if row.get("phase") == phase), None)
    if row is None:
        raise AssertionError(f"cannot find {phase} row in {path}")
    row.update({field: str(value) for field, value in values.items()})
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(
            output,
            fields,
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def mutate_phase_row(
    path: Path,
    phase: str,
    ordinal: int,
    values: dict[str, int | str],
) -> None:
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, delimiter="\t")
        fields = tuple(reader.fieldnames or ())
        rows = list(reader)
    matches = [row for row in rows if row.get("phase") == phase]
    if ordinal >= len(matches) or any(field not in fields for field in values):
        raise AssertionError(f"cannot mutate {phase} row {ordinal} in {path}")
    matches[ordinal].update({field: str(value) for field, value in values.items()})
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(
            output,
            fields,
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def stale_transition_as_previous_phase(
    root: Path,
    load: int,
    repetition: int,
    transition: str,
    previous: str,
) -> None:
    stem = root / f"load-{load:03d}/run-{repetition:02d}"
    logical_path = stem.with_suffix(".logical.tsv")
    proc_path = stem.with_suffix(".proc.tsv")
    with logical_path.open(encoding="utf-8", newline="") as source:
        logical_rows = list(csv.DictReader(source, delimiter="\t"))
    previous_logical = next(row for row in logical_rows if row["phase"] == previous)
    with proc_path.open(encoding="utf-8", newline="") as source:
        proc_rows = list(csv.DictReader(source, delimiter="\t"))
    idle = next(row for row in proc_rows if row["phase"] == "idle")
    transition_row = next(row for row in proc_rows if row["phase"] == transition)
    intermediate_non_control = int(idle["non_control_fd_count"]) + max(1, load // 2)
    values: dict[str, int | str] = {
        "phase_epoch": previous_logical["phase_epoch"],
        "phase": previous,
        "fd_count": int(transition_row["control_fd_count"]) + intermediate_non_control,
        "non_control_fd_count": intermediate_non_control,
    }
    for field in (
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
    ):
        values[field] = previous_logical[field]
    mutate_first_phase_row(proc_path, transition, values)


def retain_phase_samples(path: Path, phase: str, count: int) -> None:
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, delimiter="\t")
        fields = tuple(reader.fieldnames or ())
        rows = list(reader)
    retained = 0
    filtered = []
    for row in rows:
        if row.get("phase") != phase or retained < count:
            filtered.append(row)
            if row.get("phase") == phase:
                retained += 1
    if retained != count:
        raise AssertionError(f"cannot retain {count} {phase} rows in {path}")
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(
            output,
            fields,
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(filtered)


def replace_matrix_fields(
    root: Path,
    load: int,
    repetition: int,
    values: dict[str, int],
) -> None:
    path = root / "matrix.tsv"
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source, delimiter="\t")
        fields = tuple(reader.fieldnames or ())
        rows = list(reader)
    matches = [
        row
        for row in rows
        if row.get("load") == str(load) and row.get("repetition") == str(repetition)
    ]
    if len(matches) != 1 or any(field not in fields for field in values):
        raise AssertionError(
            f"cannot uniquely mutate matrix load {load} repetition {repetition}"
        )
    matches[0].update({field: str(value) for field, value in values.items()})
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(
            output,
            fields,
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def refresh_matrix_proc_rss(root: Path, load: int, repetition: int) -> None:
    proc_path = root / f"load-{load:03d}/run-{repetition:02d}.proc.tsv"
    with proc_path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))

    def current_rss(row: dict[str, str]) -> int:
        return max(int(row["vm_rss_bytes"]), int(row["statm_resident_bytes"]))

    by_phase: dict[str, list[int]] = {}
    for row in rows:
        by_phase.setdefault(row["phase"], []).append(current_rss(row))
    replace_matrix_fields(
        root,
        load,
        repetition,
        {
            "peak_proc_rss_bytes": max(current_rss(row) for row in rows),
            "peak_active_proc_rss_bytes": max(by_phase["active"]),
            "peak_client_connecting_proc_rss_bytes": max(
                by_phase["client_handshaking"]
            ),
            "peak_server_connecting_proc_rss_bytes": max(
                by_phase["server_handshaking"]
            ),
        },
    )


def set_phase_rss(
    root: Path,
    load: int,
    repetition: int,
    phase: str,
    value: int,
) -> None:
    path = root / f"load-{load:03d}/run-{repetition:02d}.proc.tsv"
    replace_tsv_fields(
        path,
        phase,
        {
            "vm_rss_bytes": value,
            "statm_resident_bytes": value,
        },
    )
    refresh_matrix_proc_rss(root, load, repetition)


def set_projection(root: Path, values: dict[str, int]) -> None:
    manifest = root / "manifest.tsv"
    manifest_text = manifest.read_text(encoding="utf-8")
    for field, value in values.items():
        manifest_text = re.sub(
            rf"(?m)^{re.escape(field)}\t[0-9]+$",
            f"{field}\t{value}",
            manifest_text,
        )
    manifest.write_text(manifest_text, encoding="utf-8")

    for logical in root.glob("load-*/run-*.logical.tsv"):
        with logical.open(encoding="utf-8", newline="") as source:
            reader = csv.DictReader(source, delimiter="\t")
            fields = tuple(reader.fieldnames or ())
            rows = list(reader)
        for row in rows:
            row.update({field: str(value) for field, value in values.items()})
        with logical.open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(
                output,
                fields,
                delimiter="\t",
                lineterminator="\n",
            )
            writer.writeheader()
            writer.writerows(rows)

    for load in LOADS:
        for repetition in REPETITIONS:
            replace_matrix_fields(root, load, repetition, values)


def make_active_slope_exceed_projection(root: Path) -> None:
    for repetition in REPETITIONS:
        set_phase_rss(
            root,
            128,
            repetition,
            "active",
            50 * 1024 * 1024 + repetition * 1024,
        )


def make_transition_process_peak_exceed_projection(root: Path) -> None:
    for repetition in REPETITIONS:
        set_phase_rss(
            root,
            128,
            repetition,
            "enter_active",
            50 * 1024 * 1024 + repetition * 1024,
        )


def add_moderate_transition_process_peak(root: Path) -> None:
    for repetition in REPETITIONS:
        set_phase_rss(
            root,
            128,
            repetition,
            "enter_active",
            10 * 1024 * 1024 + 128 * 100_000 + repetition * 1024,
        )


def make_active_load_non_monotonic(root: Path) -> None:
    for repetition in REPETITIONS:
        set_phase_rss(
            root,
            32,
            repetition,
            "active",
            9 * 1024 * 1024 + repetition * 1024,
        )


def make_client_load_non_monotonic(root: Path) -> None:
    for repetition in REPETITIONS:
        set_phase_rss(
            root,
            32,
            repetition,
            "client_handshaking",
            9 * 1024 * 1024 + repetition * 1024,
        )


def make_active_signal_below_spread(root: Path) -> None:
    values = (10 * 1024 * 1024, 10 * 1024 * 1024, 10_900 * 1024)
    for repetition, value in zip(REPETITIONS, values, strict=True):
        set_phase_rss(root, 0, repetition, "active", value)


def make_server_signal_below_spread(root: Path) -> None:
    values = (10 * 1024 * 1024, 10 * 1024 * 1024, 10_900 * 1024)
    for repetition, value in zip(REPETITIONS, values, strict=True):
        set_phase_rss(root, 0, repetition, "server_handshaking", value)


def make_gnu_time_peak_larger(root: Path) -> None:
    replace(
        root / "load-128/run-03.time-v.txt",
        "Maximum resident set size (kbytes): 14339\n",
        "Maximum resident set size (kbytes): 51200\n",
    )
    replace_matrix_fields(
        root,
        128,
        3,
        {"max_rss_bytes": 50 * 1024 * 1024},
    )


def add_allowed_drained_control_fd_transient(root: Path) -> None:
    mutate_phase_row(
        root / "load-032/run-01.proc.tsv",
        "drained",
        0,
        {
            "fd_count": 9,
            "control_fd_count": 2,
            "non_control_fd_count": 7,
        },
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tls-resource-analyzer-test.") as temporary:
        test_root = Path(temporary)
        baseline = test_root / "baseline"
        build_fixture(baseline)
        valid = run(baseline)
        if valid.returncode != 0:
            raise AssertionError(valid.stderr)
        if "RT02 TLS resource measurement passed" not in valid.stdout:
            raise AssertionError("valid fixture did not report success")
        for marker in (
            "rss_slope_source=sampled_phase_peak_proc_rss_bytes",
            "phase_attribution=atomic_epoch_phase_logical_counts",
            "minimum_binding_phase_samples=20",
            "minimum_baseline_phase_samples=5",
            (
                "binding_fd_population="
                "exact_logical_non_control_delta_over_idle_listener_baseline"
            ),
            "accepted_active_projection_bytes_per_channel=",
            "accepted_client_connecting_projection_bytes_per_channel=",
            "accepted_server_connecting_projection_bytes_per_channel=",
            "observed_process_peak_slope_bytes_per_channel=",
            (
                "process_peak_projection_semantics="
                "max_client_active_or_connecting_plus_max_server_active_or_connecting"
            ),
            "required_process_peak_projection_bytes_per_channel=",
            "accepted_process_peak_projection_bytes_per_channel=409600",
        ):
            if marker not in valid.stdout:
                raise AssertionError(f"valid fixture output is missing {marker!r}")

        diagnostic_peak = test_root / "gnu-time-peak-nonbinding"
        shutil.copytree(baseline, diagnostic_peak)
        make_gnu_time_peak_larger(diagnostic_peak)
        write_checksums(diagnostic_peak)
        diagnostic_result = run(diagnostic_peak)
        if diagnostic_result.returncode != 0:
            raise AssertionError(
                "diagnostic GNU time peak unexpectedly changed the binding result: "
                f"{diagnostic_result.stderr}"
            )

        control_transient = test_root / "control-fd-baseline-transient"
        shutil.copytree(baseline, control_transient)
        add_allowed_drained_control_fd_transient(control_transient)
        write_checksums(control_transient)
        control_transient_result = run(control_transient)
        if control_transient_result.returncode != 0:
            raise AssertionError(
                "allowed drained control FD transient was rejected: "
                f"{control_transient_result.stderr}"
            )

        moderate_transition = test_root / "moderate-transition-process-peak"
        shutil.copytree(baseline, moderate_transition)
        add_moderate_transition_process_peak(moderate_transition)
        write_checksums(moderate_transition)
        moderate_transition_result = run(moderate_transition)
        if moderate_transition_result.returncode != 0:
            raise AssertionError(
                "moderate transition process peak within the projection envelope "
                f"was rejected: {moderate_transition_result.stderr}"
            )
        process_peak_values = {
            line.split("=", 1)[0]: int(line.split("=", 1)[1])
            for line in moderate_transition_result.stdout.splitlines()
            if line.startswith(
                (
                    "required_process_peak_projection_bytes_per_channel=",
                    "accepted_process_peak_projection_bytes_per_channel=",
                )
            )
        }
        if not (
            PROJECTIONS["analytic_active_delta_bytes"]
            < process_peak_values[
                "required_process_peak_projection_bytes_per_channel"
            ]
            <= process_peak_values[
                "accepted_process_peak_projection_bytes_per_channel"
            ]
        ):
            raise AssertionError(
                "moderate transition process peak did not exercise the envelope"
            )

        mutations: list[tuple[str, Callable[[Path], None], str]] = [
            (
                "missing-run",
                lambda root: shutil.rmtree(root / "load-032"),
                "required regular evidence file is missing",
            ),
            (
                "missing-transcript",
                lambda root: (root / "load-128/run-03.proc-raw.txt").unlink(),
                "required regular evidence file is missing",
            ),
            (
                "bad-rss-unit",
                lambda root: replace(
                    root / "manifest.tsv", "rss_unit\tbytes\n", "rss_unit\tkib\n"
                ),
                "rss_unit must be exactly",
            ),
            (
                "kernel-task-mislabeled",
                lambda root: replace(
                    root / "manifest.tsv",
                    "proc_task_semantics\tkernel_threads\n",
                    "proc_task_semantics\tasync_tasks\n",
                ),
                "proc_task_semantics must be exactly",
            ),
            (
                "fd-partition-semantics",
                lambda root: replace(
                    root / "manifest.tsv",
                    "fd_partition_semantics\tproc_symlink_target_under_control_dir\n",
                    "fd_partition_semantics\ttotal_only\n",
                ),
                "fd_partition_semantics must be exactly",
            ),
            (
                "adapter-fd-semantics",
                lambda root: replace(
                    root / "manifest.tsv",
                    "adapter_fd_semantics\tnon_control_fd_increment_over_baseline\n",
                    "adapter_fd_semantics\ttotal_fd_increment\n",
                ),
                "adapter_fd_semantics must be exactly",
            ),
            (
                "control-fd-ceiling",
                lambda root: replace(
                    root / "manifest.tsv",
                    "control_fd_transient_delta_ceiling\t1\n",
                    "control_fd_transient_delta_ceiling\t2\n",
                ),
                "control_fd_transient_delta_ceiling must be exactly",
            ),
            (
                "active-sum",
                lambda root: replace(
                    root / "manifest.tsv",
                    "analytic_active_delta_bytes\t213000\n",
                    "analytic_active_delta_bytes\t213001\n",
                ),
                "analytic_active_delta_bytes is not the checked client/server sum",
            ),
            (
                "projection-overflow",
                lambda root: replace(
                    root / "manifest.tsv",
                    "client_active_delta_bytes\t98304\n",
                    f"client_active_delta_bytes\t{1 << 64}\n",
                ),
                "exceeds unsigned 64-bit range",
            ),
            (
                "time-unit",
                lambda root: replace(
                    root / "load-032/run-01.time-v.txt",
                    "Maximum resident set size (kbytes): 11265\n",
                    "Maximum resident set size (bytes): 11535360\n",
                ),
                "must contain one GNU time peak RSS",
            ),
            (
                "nonzero-exit",
                lambda root: (root / "load-032/run-01.exit.txt").write_text(
                    "1\n", encoding="utf-8"
                ),
                "did not exit successfully",
            ),
            (
                "proc-header",
                lambda root: replace(
                    root / "load-032/run-01.proc.tsv",
                    "kernel_thread_count",
                    "owned_task_count",
                ),
                "header does not match the contract",
            ),
            (
                "phase-relabel",
                lambda root: mutate_first_phase_row(
                    root / "load-032/run-01.proc.tsv",
                    "active",
                    {"phase": "enter_active"},
                ),
                "phase descriptor does not match logical evidence",
            ),
            (
                "phase-epoch-shift",
                lambda root: mutate_first_phase_row(
                    root / "load-032/run-01.proc.tsv",
                    "active",
                    {"phase_epoch": 6},
                ),
                "phase descriptor does not match logical evidence",
            ),
            (
                "minimum-idle-samples",
                lambda root: retain_phase_samples(
                    root / "load-032/run-01.proc.tsv",
                    "idle",
                    MIN_BASELINE_PHASE_SAMPLES - 1,
                ),
                "idle has 4 stable samples; requires at least 5",
            ),
            (
                "minimum-drained-samples",
                lambda root: retain_phase_samples(
                    root / "load-032/run-01.proc.tsv",
                    "drained",
                    MIN_BASELINE_PHASE_SAMPLES - 1,
                ),
                "drained has 4 stable samples; requires at least 5",
            ),
            (
                "minimum-active-samples",
                lambda root: retain_phase_samples(
                    root / "load-032/run-01.proc.tsv",
                    "active",
                    MIN_BINDING_PHASE_SAMPLES - 1,
                ),
                "active has 19 stable samples; requires at least 20",
            ),
            (
                "descriptor-race",
                lambda root: mutate_first_phase_row(
                    root / "load-032/run-01.proc.tsv",
                    "active",
                    {"active_channels": 0},
                ),
                "phase descriptor does not match logical evidence",
            ),
            (
                "post-start-baseline",
                lambda root: mutate_phase_row(
                    root / "load-032/run-01.proc.tsv",
                    "idle",
                    1,
                    {"fd_count": 9, "non_control_fd_count": 8},
                ),
                "idle resource population differs from the first stable idle "
                "non-control/thread baseline",
            ),
            (
                "post-drain-thread-drift",
                lambda root: mutate_phase_row(
                    root / "load-032/run-01.proc.tsv",
                    "drained",
                    0,
                    {"kernel_thread_count": 2},
                ),
                "drained resource population differs from the first stable idle "
                "non-control/thread baseline",
            ),
            (
                "stale-enter-server-under-idle",
                lambda root: stale_transition_as_previous_phase(
                    root,
                    32,
                    1,
                    "enter_server_handshaking",
                    "idle",
                ),
                "idle resource population differs from the first stable idle "
                "non-control/thread baseline",
            ),
            (
                "stale-enter-client-under-server",
                lambda root: stale_transition_as_previous_phase(
                    root,
                    32,
                    1,
                    "enter_client_handshaking",
                    "server_handshaking",
                ),
                "server_handshaking non-control descriptor population",
            ),
            (
                "stale-enter-active-under-client",
                lambda root: stale_transition_as_previous_phase(
                    root,
                    32,
                    1,
                    "enter_active",
                    "client_handshaking",
                ),
                "client_handshaking non-control descriptor population",
            ),
            (
                "stale-draining-under-active",
                lambda root: stale_transition_as_previous_phase(
                    root,
                    32,
                    1,
                    "draining",
                    "active",
                ),
                "active non-control descriptor population",
            ),
            (
                "raw-proc",
                lambda root: replace_all(
                    root / "load-032/run-01.proc-raw.txt", "[smaps_rollup]", "[maps]"
                ),
                "missing marker '[smaps_rollup]'",
            ),
            (
                "wrong-active-load",
                lambda root: replace_phase_descriptor_field(
                    root,
                    32,
                    1,
                    "active",
                    "active_channels",
                    31,
                ),
                "never proves exactly 32 active channels",
            ),
            (
                "fd-partition-mismatch",
                lambda root: replace_tsv_field(
                    root / "load-000/run-01.proc.tsv",
                    "active",
                    "fd_count",
                    10,
                ),
                "descriptor partition does not equal total",
            ),
            (
                "control-fd-ceiling-exceeded",
                lambda root: replace_tsv_fields(
                    root / "load-000/run-01.proc.tsv",
                    "active",
                    {"fd_count": 10, "control_fd_count": 3},
                ),
                "transient control file descriptor delta 2 exceeds ceiling 1",
            ),
            (
                "server-binding-underpopulation",
                lambda root: replace_tsv_fields(
                    root / "load-032/run-01.proc.tsv",
                    "server_handshaking",
                    {"fd_count": 72, "non_control_fd_count": 70},
                ),
                "server_handshaking non-control descriptor population 70 does not equal "
                "idle listener baseline 7 plus logical delta 64",
            ),
            (
                "client-binding-overpopulation",
                lambda root: replace_tsv_fields(
                    root / "load-032/run-01.proc.tsv",
                    "client_handshaking",
                    {"fd_count": 42, "non_control_fd_count": 40},
                ),
                "client_handshaking non-control descriptor population 40 does not equal "
                "idle listener baseline 7 plus logical delta 32",
            ),
            (
                "adapter-fd-projection-exceeded",
                lambda root: replace_tsv_fields(
                    root / "load-000/run-01.proc.tsv",
                    "active",
                    {"fd_count": 10, "non_control_fd_count": 8},
                ),
                "active non-control descriptor population 8 does not equal idle "
                "listener baseline 7 plus logical delta 0",
            ),
            (
                "wrong-server-handshake-load",
                lambda root: replace_phase_descriptor_field(
                    root,
                    32,
                    1,
                    "server_handshaking",
                    "server_connecting_channels",
                    31,
                ),
                "never proves exactly 32 concurrent server handshakes",
            ),
            (
                "fd-leak",
                lambda root: replace_tsv_fields(
                    root / "load-032/run-01.proc.tsv",
                    "drained",
                    {"fd_count": 9, "non_control_fd_count": 8},
                ),
                "drained resource population differs from the first stable idle "
                "non-control/thread baseline",
            ),
            (
                "kernel-thread-leak",
                lambda root: replace_tsv_field(
                    root / "load-032/run-01.proc.tsv",
                    "drained",
                    "kernel_thread_count",
                    2,
                ),
                "drained resource population differs from the first stable idle "
                "non-control/thread baseline",
            ),
            (
                "task-leak",
                lambda root: replace_phase_descriptor_field(
                    root,
                    32,
                    1,
                    "drained",
                    "adapter_owned_tasks",
                    1,
                ),
                "adapter unexpectedly reports spawned task ownership",
            ),
            (
                "caller-task-undercount",
                lambda root: replace_phase_descriptor_field(
                    root,
                    32,
                    1,
                    "client_handshaking",
                    "harness_owned_tasks",
                    31,
                ),
                "caller task count does not equal 32",
            ),
            (
                "permit-leak",
                lambda root: replace_phase_descriptor_field(
                    root,
                    32,
                    1,
                    "drained",
                    "held_permits",
                    1,
                ),
                "leaked permits",
            ),
            (
                "buffer-leak",
                lambda root: replace_phase_descriptor_field(
                    root,
                    32,
                    1,
                    "drained",
                    "known_buffer_bytes",
                    1,
                ),
                "leaked known buffers",
            ),
            (
                "fd-ceiling",
                lambda root: replace_all(
                    root / "load-128/run-01.logical.tsv",
                    "\t600\t300\t40000\t",
                    "\t200\t300\t40000\t",
                ),
                "peak non-control file descriptors",
            ),
            (
                "caller-task-ceiling",
                lambda root: replace_all(
                    root / "load-032/run-01.logical.tsv",
                    "\t600\t300\t40000\t",
                    "\t600\t31\t40000\t",
                ),
                "peak caller-required tasks",
            ),
            (
                "matrix-tamper",
                lambda root: replace(
                    root / "matrix.tsv",
                    "0\t1\t0\t10486784\t",
                    "0\t1\t0\t10486785\t",
                ),
                "does not match raw evidence",
            ),
            (
                "transition-process-peak-underprojection",
                make_transition_process_peak_exceed_projection,
                "analytic process-peak projection 409600 is below required",
            ),
            (
                "active-rss-slope-underprojection",
                make_active_slope_exceed_projection,
                "analytic active projection 213000 is below required",
            ),
            (
                "active-only-undercount",
                lambda root: set_projection(
                    root,
                    {
                        "client_active_delta_bytes": 40_000,
                        "server_active_delta_bytes": 60_000,
                        "analytic_active_delta_bytes": 100_000,
                    },
                ),
                "analytic active projection 100000 is below required",
            ),
            (
                "client-connecting-only-undercount",
                lambda root: set_projection(
                    root,
                    {
                        "client_connecting_delta_bytes": 100_000,
                        "analytic_connecting_delta_bytes": 312_992,
                    },
                ),
                "analytic client-handshaking projection 100000 is below required",
            ),
            (
                "server-connecting-only-undercount",
                lambda root: set_projection(
                    root,
                    {
                        "server_connecting_delta_bytes": 100_000,
                        "analytic_connecting_delta_bytes": 296_608,
                    },
                ),
                "analytic server-handshaking projection 100000 is below required",
            ),
            (
                "active-load-non-monotonic",
                make_active_load_non_monotonic,
                "active RSS is not strictly monotonic across loads 0 and 32",
            ),
            (
                "client-load-non-monotonic",
                make_client_load_non_monotonic,
                "client-handshaking RSS is not strictly monotonic across loads 0 and 32",
            ),
            (
                "active-signal-below-intra-load-spread",
                make_active_signal_below_spread,
                "active RSS load signal",
            ),
            (
                "server-signal-below-intra-load-spread",
                make_server_signal_below_spread,
                "server-handshaking RSS load signal",
            ),
            (
                "extra-artifact",
                lambda root: (root / "unhashed.txt").write_text(
                    "extra\n", encoding="utf-8"
                ),
                "SHA256SUMS does not cover exactly every evidence file",
            ),
            (
                "digest-tamper",
                lambda root: (root / "load-000/run-01.harness.txt").write_text(
                    "tampered\n", encoding="utf-8"
                ),
                "SHA-256 mismatch",
            ),
            (
                "symlink-artifact",
                lambda root: os.symlink(
                    "load-000/run-01.harness.txt", root / "linked-artifact"
                ),
                "must not contain symbolic links",
            ),
        ]
        for name, mutation, expected in mutations:
            if name in {"digest-tamper", "extra-artifact", "symlink-artifact"}:
                candidate = test_root / name
                shutil.copytree(baseline, candidate)
                mutation(candidate)
                result = run(candidate)
                if result.returncode == 0 or expected not in result.stderr:
                    raise AssertionError(f"{name} mutation was not rejected correctly")
                continue
            expect_failure(baseline, test_root, name, mutation, expected)

    print(f"RT02 TLS resource analyzer mutation tests passed ({len(mutations)} mutations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
