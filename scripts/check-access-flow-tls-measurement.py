#!/usr/bin/env python3
"""Keep the binding RT02 measurement harness and evidence gate non-vacuous."""

from __future__ import annotations

import os
import sys
from pathlib import Path


ROOT = Path(
    os.environ.get(
        "ACCESS_FLOW_TLS_MEASUREMENT_ROOT",
        Path(__file__).resolve().parent.parent,
    )
)

FILES = {
    "runner": ROOT / "scripts/measure-access-flow-tls-resources.sh",
    "analyzer": ROOT / "scripts/analyze-access-flow-tls-resources.py",
    "analyzer_test": ROOT / "scripts/tests/analyze-access-flow-tls-resources-test.py",
    "sampler_test": ROOT / "scripts/tests/measure-access-flow-tls-sampler-test.py",
    "example": (
        ROOT
        / "crates/access-flow-conformance/examples/tls_resource_measure.rs"
    ),
}

RUNNER_MARKERS = (
    "LOADS=(0 32 128)",
    "REPETITIONS=(1 2 3)",
    "CONTROL_FD_TRANSIENT_DELTA_CEILING=1",
    "MIN_BINDING_PHASE_SAMPLES=20",
    "MIN_BASELINE_PHASE_SAMPLES=5",
    "cargo build --locked --release",
    "--example tls_resource_measure",
    "/usr/bin/time -v",
    "/proc",
    "kernel_thread_count",
    "control_fd_count",
    "non_control_fd_count",
    "os.readlink",
    "except FileNotFoundError:\n            return None",
    "if descriptor_partition is None:\n                continue",
    "descriptor_before = read_phase_descriptor()",
    "descriptor_after = read_phase_descriptor()",
    "if descriptor_after != descriptor_before:",
    "phase_epoch",
    '"enter_server_handshaking"',
    '"enter_client_handshaking"',
    '"enter_active"',
    '"draining"',
    '"sampler-idle-ready"',
    '"sampler-drained-ready"',
    '"five stable idle samples"',
    '"five stable drained samples"',
    "idle_sample_count >= minimum_baseline_samples",
    "drained_sample_count >= minimum_baseline_samples",
    "smaps_rollup",
    "SHA256SUMS",
    "python3 \"$ANALYZER\" assemble",
    "python3 \"$ANALYZER\" validate",
    "idle-ready",
    "server-handshaking-ready",
    "continue-client-handshaking",
    "client-handshaking-ready",
    "continue-active",
    "drained-ready",
    "pidfd_open",
    "process_exited",
    "sampling_complete",
    "is_proc_read_error",
    "measurement process exited during metric collection",
    "measurement process exited before drained sampling",
    "required /proc status fields are unavailable for a live process",
)

ANALYZER_MARKERS = (
    "LOADS = (0, 32, 128)",
    "REPETITIONS = (1, 2, 3)",
    "RSS_MARGIN_BYTES = 64 * 1024",
    "CONTROL_FD_TRANSIENT_DELTA_CEILING = 1",
    "MIN_BINDING_PHASE_SAMPLES = 20",
    "MIN_BASELINE_PHASE_SAMPLES = 5",
    "atomic_epoch_phase_logical_counts",
    "phase descriptor does not match logical evidence",
    "stable samples",
    "requires at least",
    "exact_logical_non_control_delta_over_idle_listener_baseline",
    "first stable idle non-control/thread baseline",
    '"enter_server_handshaking"',
    '"enter_client_handshaking"',
    '"enter_active"',
    "harness_peer_socket_count",
    "proc_task_semantics",
    "kernel_threads",
    "logical_task_semantics",
    "adapter_owned_async_tasks",
    "harness_task_semantics",
    "caller_spawned_setup_tasks",
    "analytic_task_semantics",
    "caller_required_polling_tasks",
    "known_buffer_semantics",
    "explicit_adapter_application_buffers",
    "analytic_tls_byte_semantics",
    "private_tls_and_adapter_projection_bytes",
    "fd_partition_semantics",
    "proc_symlink_target_under_control_dir",
    "adapter_fd_semantics",
    "non_control_fd_increment_over_baseline",
    "control_fd_transient_delta_ceiling",
    "control_fd_count",
    "non_control_fd_count",
    "peak_active_proc_rss_bytes",
    "peak_client_connecting_proc_rss_bytes",
    "peak_server_connecting_proc_rss_bytes",
    "observed_process_peak_slope_bytes_per_channel",
    "process_peak_projection_semantics",
    "max_client_active_or_connecting_plus_max_server_active_or_connecting",
    "required_process_peak_projection_bytes_per_channel",
    "accepted_process_peak_projection_bytes_per_channel",
    "calculate_phase_slope",
    "worst intra-load spread",
    "sampled_phase_peak_proc_rss_bytes",
    "client_active_delta_bytes",
    "server_active_delta_bytes",
    "analytic_active_delta_bytes",
    "analytic_connecting_delta_bytes",
    "projected_fd_ceiling",
    "projected_owned_task_ceiling",
    "projected_permit_ceiling",
    "projected_analytic_tls_ceiling_bytes",
    "projected_known_buffer_ceiling_bytes",
    "SHA256SUMS",
)

EXAMPLE_MARKERS = (
    "--channels",
    "--control-dir",
    "debug_assertions",
    "logical.tsv",
    "phase_epoch",
    "publish_phase_descriptor",
    '"enter_server_handshaking"',
    '"enter_client_handshaking"',
    '"enter_active"',
    "idle-ready",
    "start",
    "server-handshaking-ready",
    "continue-client-handshaking",
    "client-handshaking-ready",
    "continue-active",
    "capture_client_hello",
    "captured handshake is not a ClientHello",
    "ready",
    "stop",
    "drained-ready",
    "finish",
    "adapter_owned_tasks",
    "harness_owned_tasks",
    "harness_peer_socket_count",
    "held_permits",
    "known_buffer_bytes",
    "client_active_delta_bytes",
    "server_active_delta_bytes",
    "analytic_active_delta_bytes",
    "analytic_connecting_delta_bytes",
    "projected_fd_ceiling",
    "projected_owned_task_ceiling",
    "projected_permit_ceiling",
    "projected_analytic_tls_ceiling_bytes",
    "projected_known_buffer_ceiling_bytes",
)

SAMPLER_TEST_MARKERS = (
    "unreaped-short-lived-child",
    "wait_for_zombie",
    "sampler did not wait for finish",
    "well-formed final drained row",
    "premature-exit-is-rejected",
)


class InventoryError(ValueError):
    pass


def read_regular(path: Path, description: str) -> str:
    if path.is_symlink() or not path.is_file():
        raise InventoryError(f"{description} is not a regular file: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise InventoryError(f"cannot read {description}: {error}") from error


def require_markers(text: str, markers: tuple[str, ...], description: str) -> None:
    for marker in markers:
        if marker not in text:
            raise InventoryError(f"{description} is missing contract marker {marker!r}")


def validate() -> None:
    runner = read_regular(FILES["runner"], "measurement runner")
    analyzer = read_regular(FILES["analyzer"], "measurement analyzer")
    analyzer_test = read_regular(FILES["analyzer_test"], "analyzer mutation test")
    sampler_test = read_regular(FILES["sampler_test"], "sampler lifecycle test")
    example = read_regular(FILES["example"], "release measurement example")

    require_markers(runner, RUNNER_MARKERS, "measurement runner")
    require_markers(analyzer, ANALYZER_MARKERS, "measurement analyzer")
    require_markers(example, EXAMPLE_MARKERS, "release measurement example")
    require_markers(sampler_test, SAMPLER_TEST_MARKERS, "sampler lifecycle test")
    if runner.count("cargo build --locked --release") != 1:
        raise InventoryError("runner must build the release example exactly once")
    if "cargo run" in runner:
        raise InventoryError("runner must not rebuild the example per trial")
    if "21 mutations" not in analyzer_test and "len(mutations)" not in analyzer_test:
        raise InventoryError("analyzer mutation suite has no counted mutation result")
    required_analyzer_mutations = (
        "digest-tamper",
        "active-rss-slope-underprojection",
        "transition-process-peak-underprojection",
        "moderate-transition-process-peak",
        "active-only-undercount",
        "client-connecting-only-undercount",
        "server-connecting-only-undercount",
        "active-load-non-monotonic",
        "client-load-non-monotonic",
        "active-signal-below-intra-load-spread",
        "server-signal-below-intra-load-spread",
        "gnu-time-peak-nonbinding",
        "phase-relabel",
        "phase-epoch-shift",
        "minimum-active-samples",
        "minimum-idle-samples",
        "minimum-drained-samples",
        "descriptor-race",
        "post-start-baseline",
        "post-drain-thread-drift",
        "control-fd-baseline-transient",
        "stale-enter-server-under-idle",
        "stale-enter-client-under-server",
        "stale-enter-active-under-client",
        "stale-draining-under-active",
        "server-binding-underpopulation",
        "client-binding-overpopulation",
    )
    if any(marker not in analyzer_test for marker in required_analyzer_mutations):
        raise InventoryError(
            "analyzer mutation suite omits phase binding or soundness cases"
        )


def main() -> int:
    try:
        validate()
    except InventoryError as error:
        print(f"RT02 TLS measurement inventory failed: {error}", file=sys.stderr)
        return 1
    print("RT02 TLS measurement inventory passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
