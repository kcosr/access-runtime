#!/usr/bin/env python3
"""Mutation tests for the RT02 TLS measurement inventory."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent.parent
CHECKER = ROOT / "scripts/check-access-flow-tls-measurement.py"


def run(candidate: Path) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["ACCESS_FLOW_TLS_MEASUREMENT_ROOT"] = str(candidate)
    return subprocess.run(
        [sys.executable, str(CHECKER)],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
    )


def remove_marker(path: Path, marker: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker not in text:
        raise AssertionError(f"missing mutation marker {marker!r} in {path}")
    path.write_text(text.replace(marker, "removed-marker"), encoding="utf-8")


def expect_failure(
    baseline: Path,
    test_root: Path,
    name: str,
    relative: str,
    marker: str,
    expected: str,
) -> None:
    candidate = test_root / name
    shutil.copytree(baseline, candidate)
    remove_marker(candidate / relative, marker)
    result = run(candidate)
    if result.returncode == 0:
        raise AssertionError(f"{name} mutation was accepted")
    if expected not in result.stderr:
        raise AssertionError(
            f"{name} failed for the wrong reason; expected {expected!r}; "
            f"got {result.stderr!r}"
        )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tls-measurement-inventory-test.") as temporary:
        test_root = Path(temporary)
        baseline = test_root / "baseline"
        (baseline / "scripts/tests").mkdir(parents=True)
        (baseline / "crates/access-flow-conformance/examples").mkdir(parents=True)
        for relative in (
            "scripts/measure-access-flow-tls-resources.sh",
            "scripts/analyze-access-flow-tls-resources.py",
            "scripts/tests/analyze-access-flow-tls-resources-test.py",
            "scripts/tests/measure-access-flow-tls-sampler-test.py",
        ):
            shutil.copy2(ROOT / relative, baseline / relative)
        example_markers = (
            "--channels --control-dir debug_assertions logical.tsv idle-ready "
            "start server-handshaking-ready continue-client-handshaking "
            "client-handshaking-ready continue-active ready stop drained-ready finish "
            "capture_client_hello captured handshake is not a ClientHello "
            "adapter_owned_tasks harness_owned_tasks harness_peer_socket_count held_permits "
            'phase_epoch publish_phase_descriptor "enter_server_handshaking" '
            '"enter_client_handshaking" "enter_active" '
            "known_buffer_bytes client_active_delta_bytes server_active_delta_bytes "
            "analytic_active_delta_bytes analytic_connecting_delta_bytes "
            "projected_fd_ceiling "
            "projected_owned_task_ceiling projected_permit_ceiling "
            "projected_analytic_tls_ceiling_bytes "
            "projected_known_buffer_ceiling_bytes"
        )
        (baseline / "crates/access-flow-conformance/examples/tls_resource_measure.rs").write_text(
            example_markers + "\n",
            encoding="utf-8",
        )
        passing = run(baseline)
        if passing.returncode != 0:
            raise AssertionError(passing.stderr)

        cases = (
            (
                "minimum-baseline-samples",
                "scripts/measure-access-flow-tls-resources.sh",
                "MIN_BASELINE_PHASE_SAMPLES=5",
                "MIN_BASELINE_PHASE_SAMPLES=5",
            ),
            (
                "loads",
                "scripts/measure-access-flow-tls-resources.sh",
                "LOADS=(0 32 128)",
                "LOADS=(0 32 128)",
            ),
            (
                "release-build",
                "scripts/measure-access-flow-tls-resources.sh",
                "cargo build --locked --release",
                "cargo build --locked --release",
            ),
            (
                "control-fd-ceiling",
                "scripts/measure-access-flow-tls-resources.sh",
                "CONTROL_FD_TRANSIENT_DELTA_CEILING=1",
                "CONTROL_FD_TRANSIENT_DELTA_CEILING=1",
            ),
            (
                "minimum-binding-samples",
                "scripts/measure-access-flow-tls-resources.sh",
                "MIN_BINDING_PHASE_SAMPLES=20",
                "MIN_BINDING_PHASE_SAMPLES=20",
            ),
            (
                "descriptor-double-read",
                "scripts/measure-access-flow-tls-resources.sh",
                "if descriptor_after != descriptor_before:",
                "if descriptor_after != descriptor_before:",
            ),
            (
                "sampler-idle-ready",
                "scripts/measure-access-flow-tls-resources.sh",
                '"sampler-idle-ready"',
                '"sampler-idle-ready"',
            ),
            (
                "sampler-drained-ready",
                "scripts/measure-access-flow-tls-resources.sh",
                '"sampler-drained-ready"',
                '"sampler-drained-ready"',
            ),
            (
                "fd-symlink-classification",
                "scripts/measure-access-flow-tls-resources.sh",
                "os.readlink",
                "os.readlink",
            ),
            (
                "fd-disappearance-discard",
                "scripts/measure-access-flow-tls-resources.sh",
                "except FileNotFoundError:\n            return None",
                "except FileNotFoundError",
            ),
            (
                "fd-disappearance-retry",
                "scripts/measure-access-flow-tls-resources.sh",
                "if descriptor_partition is None:\n                continue",
                "if descriptor_partition is None",
            ),
            (
                "gnu-time",
                "scripts/measure-access-flow-tls-resources.sh",
                "/usr/bin/time -v",
                "/usr/bin/time -v",
            ),
            (
                "digest",
                "scripts/measure-access-flow-tls-resources.sh",
                "SHA256SUMS",
                "SHA256SUMS",
            ),
            (
                "slope-margin",
                "scripts/analyze-access-flow-tls-resources.py",
                "RSS_MARGIN_BYTES = 64 * 1024",
                "RSS_MARGIN_BYTES = 64 * 1024",
            ),
            (
                "kernel-thread-label",
                "scripts/analyze-access-flow-tls-resources.py",
                "kernel_threads",
                "kernel_threads",
            ),
            (
                "fd-partition-semantics",
                "scripts/analyze-access-flow-tls-resources.py",
                "proc_symlink_target_under_control_dir",
                "proc_symlink_target_under_control_dir",
            ),
            (
                "non-control-fd",
                "scripts/analyze-access-flow-tls-resources.py",
                "non_control_fd_count",
                "non_control_fd_count",
            ),
            (
                "active-proc-rss",
                "scripts/analyze-access-flow-tls-resources.py",
                "peak_active_proc_rss_bytes",
                "peak_active_proc_rss_bytes",
            ),
            (
                "phase-slope",
                "scripts/analyze-access-flow-tls-resources.py",
                "calculate_phase_slope",
                "calculate_phase_slope",
            ),
            (
                "noise-separation",
                "scripts/analyze-access-flow-tls-resources.py",
                "worst intra-load spread",
                "worst intra-load spread",
            ),
            (
                "phase-attribution",
                "scripts/analyze-access-flow-tls-resources.py",
                "atomic_epoch_phase_logical_counts",
                "atomic_epoch_phase_logical_counts",
            ),
            (
                "binding-fd-population",
                "scripts/analyze-access-flow-tls-resources.py",
                "exact_logical_non_control_delta_over_idle_listener_baseline",
                "exact_logical_non_control_delta_over_idle_listener_baseline",
            ),
            (
                "active-undercount-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "active-only-undercount",
                "phase binding or soundness cases",
            ),
            (
                "connecting-undercount-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "client-connecting-only-undercount",
                "phase binding or soundness cases",
            ),
            (
                "signal-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "active-signal-below-intra-load-spread",
                "phase binding or soundness cases",
            ),
            (
                "connecting-monotonic-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "client-load-non-monotonic",
                "phase binding or soundness cases",
            ),
            (
                "connecting-signal-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "server-signal-below-intra-load-spread",
                "phase binding or soundness cases",
            ),
            (
                "phase-relabel-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "phase-relabel",
                "phase binding or soundness cases",
            ),
            (
                "minimum-sample-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "minimum-active-samples",
                "phase binding or soundness cases",
            ),
            (
                "descriptor-race-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "descriptor-race",
                "phase binding or soundness cases",
            ),
            (
                "post-start-baseline-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "post-start-baseline",
                "phase binding or soundness cases",
            ),
            (
                "stale-transition-mutation",
                "scripts/tests/analyze-access-flow-tls-resources-test.py",
                "stale-enter-client-under-server",
                "phase binding or soundness cases",
            ),
            (
                "sampler-zombie-regression",
                "scripts/tests/measure-access-flow-tls-sampler-test.py",
                "unreaped-short-lived-child",
                "sampler lifecycle test",
            ),
            (
                "client-delta",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "client_active_delta_bytes",
                "client_active_delta_bytes",
            ),
            (
                "drain-barrier",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "drained-ready",
                "drained-ready",
            ),
            (
                "server-handshake-barrier",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "server-handshaking-ready",
                "server-handshaking-ready",
            ),
            (
                "client-handshake-barrier",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "client-handshaking-ready",
                "client-handshaking-ready",
            ),
            (
                "analytic-tls-bytes",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "projected_analytic_tls_ceiling_bytes",
                "projected_analytic_tls_ceiling_bytes",
            ),
            (
                "client-hello-capture",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "capture_client_hello",
                "capture_client_hello",
            ),
            (
                "client-hello-type",
                "crates/access-flow-conformance/examples/tls_resource_measure.rs",
                "captured handshake is not a ClientHello",
                "captured handshake is not a ClientHello",
            ),
        )
        for name, relative, marker, expected in cases:
            expect_failure(baseline, test_root, name, relative, marker, expected)

        missing_example = test_root / "missing-example"
        shutil.copytree(baseline, missing_example)
        (
            missing_example
            / "crates/access-flow-conformance/examples/tls_resource_measure.rs"
        ).unlink()
        result = run(missing_example)
        if result.returncode == 0 or "is not a regular file" not in result.stderr:
            raise AssertionError("missing example was not rejected")

    print(
        "RT02 TLS measurement inventory mutation tests passed "
        f"({len(cases) + 1} mutations)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
