#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
ANALYZER="$ROOT/scripts/analyze-access-flow-tls-resources.py"
LOADS=(0 32 128)
REPETITIONS=(1 2 3)
START_TIMEOUT_SECONDS=60
ACTIVE_HOLD_SECONDS=2
HANDSHAKE_HOLD_SECONDS=2
SAMPLE_INTERVAL_SECONDS=0.02
CONTROL_FD_TRANSIENT_DELTA_CEILING=1
MIN_BINDING_PHASE_SAMPLES=20
MIN_BASELINE_PHASE_SAMPLES=5

usage() {
    cat >&2 <<'EOF'
usage: scripts/measure-access-flow-tls-resources.sh \
    --output-dir ABSOLUTE_EMPTY_DIRECTORY \
    --cargo-target-dir ABSOLUTE_EMPTY_DIRECTORY

The release example must implement:
  tls_resource_measure --channels 0|32|128 --control-dir ABSOLUTE_DIRECTORY

Control protocol:
  writes pid, an epoch-bound idle descriptor, logical.tsv, and idle-ready;
  waits for start
  holds exactly N concurrent server handshakes at server-handshaking-ready;
  waits for continue-client-handshaking
  holds exactly N concurrent client handshakes at client-handshaking-ready;
  waits for continue-active
  writes phase=active and ready after exactly N live channels; waits for stop
  drains to the idle logical baseline, writes phase=drained and drained-ready;
  waits for finish, then exits successfully
EOF
    exit 2
}

OUTPUT_DIR=
TARGET_DIR=
while (($# > 0)); do
    case "$1" in
        --output-dir)
            (($# >= 2)) || usage
            OUTPUT_DIR=$2
            shift 2
            ;;
        --cargo-target-dir)
            (($# >= 2)) || usage
            TARGET_DIR=$2
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

[[ -n $OUTPUT_DIR && -n $TARGET_DIR ]] || usage
[[ $OUTPUT_DIR = /* && $TARGET_DIR = /* ]] || {
    printf 'measurement output and Cargo target directories must be absolute\n' >&2
    exit 1
}

OUTPUT_DIR=$(realpath -m -- "$OUTPUT_DIR")
TARGET_DIR=$(realpath -m -- "$TARGET_DIR")
[[ $OUTPUT_DIR != "$TARGET_DIR" ]] || {
    printf 'measurement output and Cargo target directories must differ\n' >&2
    exit 1
}
case "$OUTPUT_DIR/" in
    "$ROOT/"*) printf 'measurement evidence must be outside the repository\n' >&2; exit 1 ;;
esac
case "$TARGET_DIR/" in
    "$ROOT/"*) printf 'Cargo build output must be outside the repository\n' >&2; exit 1 ;;
esac

mkdir -p -- "$OUTPUT_DIR" "$TARGET_DIR"
if find "$OUTPUT_DIR" -mindepth 1 -print -quit | grep -q .; then
    printf 'measurement output directory is not empty: %s\n' "$OUTPUT_DIR" >&2
    exit 1
fi
if find "$TARGET_DIR" -mindepth 1 -print -quit | grep -q .; then
    printf 'Cargo target directory is not empty: %s\n' "$TARGET_DIR" >&2
    exit 1
fi

command -v /usr/bin/time >/dev/null
command -v python3 >/dev/null
command -v sha256sum >/dev/null
command -v rustc >/dev/null
command -v cargo >/dev/null
[[ -x $ANALYZER ]] || {
    printf 'resource analyzer is not executable: %s\n' "$ANALYZER" >&2
    exit 1
}

cd "$ROOT"
git diff --quiet
git diff --cached --quiet
[[ -z $(git status --porcelain --untracked-files=all) ]] || {
    printf 'measurement requires a clean Runtime checkout\n' >&2
    exit 1
}

TIME_PID=
HARNESS_PID=
SAMPLER_PID=
cleanup() {
    local status=$?
    if [[ -n $HARNESS_PID ]]; then
        kill "$HARNESS_PID" 2>/dev/null || true
    fi
    if [[ -n $TIME_PID ]]; then
        kill "$TIME_PID" 2>/dev/null || true
    fi
    if [[ -n $SAMPLER_PID ]]; then
        kill "$SAMPLER_PID" 2>/dev/null || true
    fi
    find "$TARGET_DIR" -mindepth 1 -delete 2>/dev/null || true
    exit "$status"
}
trap cleanup EXIT INT TERM

export CARGO_TARGET_DIR=$TARGET_DIR
cargo build --locked --release \
    -p access-flow-conformance --example tls_resource_measure
BINARY="$TARGET_DIR/release/examples/tls_resource_measure"
[[ -x $BINARY ]] || {
    printf 'release measurement example was not built: %s\n' "$BINARY" >&2
    exit 1
}

RUNTIME_COMMIT=$(git rev-parse HEAD)
RUNTIME_TREE=$(git rev-parse 'HEAD^{tree}')
CARGO_LOCK_SHA256=$(sha256sum Cargo.lock | awk '{print $1}')
BINARY_SHA256=$(sha256sum "$BINARY" | awk '{print $1}')
RUNNER_SHA256=$(sha256sum "$ROOT/scripts/measure-access-flow-tls-resources.sh" | awk '{print $1}')
ANALYZER_SHA256=$(sha256sum "$ANALYZER" | awk '{print $1}')

{
    printf 'runtime_commit=%s\n' "$RUNTIME_COMMIT"
    printf 'runtime_tree=%s\n' "$RUNTIME_TREE"
    printf 'cargo_lock_sha256=%s\n' "$CARGO_LOCK_SHA256"
    printf 'binary_sha256=%s\n' "$BINARY_SHA256"
    printf 'runner_sha256=%s\n' "$RUNNER_SHA256"
    printf 'analyzer_sha256=%s\n' "$ANALYZER_SHA256"
    printf 'utc_started=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    printf 'page_size_bytes=%s\n' "$(getconf PAGESIZE)"
    printf '%s\n' '--- uname ---'
    uname -a
    printf '%s\n' '--- os-release ---'
    cat /etc/os-release
    printf '%s\n' '--- rustc ---'
    rustc -Vv
    printf '%s\n' '--- cargo ---'
    cargo -V
    printf '%s\n' '--- GNU time ---'
    /usr/bin/time --version
    printf '%s\n' '--- binary linkage ---'
    ldd "$BINARY" 2>&1 || true
} >"$OUTPUT_DIR/host.txt"

wait_for_file() {
    local path=$1
    local owner_pid=$2
    local description=$3
    local deadline=$((SECONDS + START_TIMEOUT_SECONDS))
    while [[ ! -f $path ]]; do
        if ! kill -0 "$owner_pid" 2>/dev/null; then
            printf '%s exited before publishing %s\n' "$owner_pid" "$description" >&2
            return 1
        fi
        if ((SECONDS >= deadline)); then
            printf 'timed out waiting for %s\n' "$description" >&2
            return 1
        fi
        sleep 0.02
    done
}

start_proc_sampler() {
    local pid=$1
    local control_dir=$2
    local proc_tsv=$3
    local proc_raw=$4
    local sampler_log=$5
    python3 - "$pid" "$control_dir" "$proc_tsv" "$proc_raw" \
        "$SAMPLE_INTERVAL_SECONDS" "$MIN_BASELINE_PHASE_SAMPLES" \
        >"$sampler_log" 2>&1 <<'PY' &
from __future__ import annotations

import os
import select
import sys
import time
from pathlib import Path

pid = int(sys.argv[1])
control = Path(sys.argv[2])
tsv_path = Path(sys.argv[3])
raw_path = Path(sys.argv[4])
interval = float(sys.argv[5])
minimum_baseline_samples = int(sys.argv[6])
proc = Path("/proc") / str(pid)
if not hasattr(os, "pidfd_open"):
    raise RuntimeError("Linux pidfd_open is required for process lifecycle sampling")
pidfd = os.pidfd_open(pid)
exit_events = select.poll()
exit_events.register(pidfd, select.POLLIN | select.POLLERR | select.POLLHUP)
page_size = os.sysconf("SC_PAGE_SIZE")
control_prefix = f"{control}/"
allowed_phases = {
    "idle",
    "enter_server_handshaking",
    "server_handshaking",
    "enter_client_handshaking",
    "client_handshaking",
    "enter_active",
    "active",
    "draining",
    "drained",
}
descriptor_count_fields = (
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


def read_phase_descriptor() -> tuple[int | str, ...] | None:
    try:
        content = (control / "phase").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None
    if not content.endswith("\n") or content.count("\n") != 1:
        return None
    fields = content[:-1].split("\t")
    if len(fields) != 2 + len(descriptor_count_fields):
        return None
    try:
        epoch = int(fields[0])
        counts = tuple(int(field) for field in fields[2:])
    except ValueError:
        return None
    phase = fields[1]
    if epoch <= 0 or phase not in allowed_phases or any(count < 0 for count in counts):
        return None
    return (epoch, phase, *counts)


def publish_control_file(name: str) -> None:
    with (control / name).open("x", encoding="ascii") as output:
        output.flush()
        os.fsync(output.fileno())


def status_values(status: str) -> tuple[int, int, int] | None:
    values: dict[str, int] = {}
    for line in status.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in {"VmRSS:", "VmHWM:", "Threads:"}:
            values[parts[0]] = int(parts[1])
    if not {"VmRSS:", "VmHWM:", "Threads:"} <= values.keys():
        return None
    return values["VmRSS:"] * 1024, values["VmHWM:"] * 1024, values["Threads:"]


def fd_partition() -> tuple[int, int, int] | None:
    entries = list((proc / "fd").iterdir())
    control_count = 0
    for entry in entries:
        try:
            target = os.readlink(entry)
        except FileNotFoundError:
            return None
        if target.startswith(control_prefix):
            control_count += 1
    total = len(entries)
    return total, control_count, total - control_count


def process_exited(wait_seconds: float = 0) -> bool:
    timeout_ms = max(0, int(wait_seconds * 1000))
    return bool(exit_events.poll(timeout_ms))


def discard_post_drain_exit_or_fail_premature() -> bool:
    if not process_exited(interval):
        return False
    if sampler_drained_ready:
        return True
    raise RuntimeError("measurement process exited during metric collection")


def sampling_complete() -> bool:
    return (
        sampler_drained_ready
        and (control / "drained-ready").is_file()
        and (control / "finish").is_file()
    )


def is_proc_read_error(error: OSError) -> bool:
    if isinstance(error, ProcessLookupError):
        return True
    filename = getattr(error, "filename", None)
    return isinstance(filename, str) and (
        filename == str(proc) or filename.startswith(f"{proc}/")
    )


last_phase_epoch: int | None = None
idle_sample_count = 0
drained_sample_count = 0
sampler_idle_ready = False
sampler_drained_ready = False
with (
    tsv_path.open("w", encoding="utf-8", buffering=1) as tsv,
    raw_path.open("w", encoding="utf-8", buffering=1) as raw,
):
    tsv.write(
        "monotonic_ns\tphase_epoch\tphase\t"
        + "\t".join(descriptor_count_fields)
        + "\tvm_rss_bytes\tvm_hwm_bytes\tfd_count\t"
        "control_fd_count\tnon_control_fd_count\tkernel_thread_count\t"
        "statm_resident_bytes\n"
    )
    tsv.flush()
    raw.flush()
    while True:
        if sampling_complete():
            break
        if process_exited():
            if sampler_drained_ready:
                time.sleep(interval)
                continue
            raise RuntimeError("measurement process exited before drained sampling")
        descriptor_before = read_phase_descriptor()
        if descriptor_before is None:
            time.sleep(interval)
            continue
        try:
            monotonic_ns = time.monotonic_ns()
            status = (proc / "status").read_text(encoding="ascii")
            try:
                status_metrics = status_values(status)
            except ValueError as error:
                if discard_post_drain_exit_or_fail_premature():
                    continue
                raise RuntimeError("invalid numeric /proc status field") from error
            if status_metrics is None:
                if discard_post_drain_exit_or_fail_premature():
                    continue
                raise RuntimeError(
                    "required /proc status fields are unavailable for a live process"
                )
            vm_rss, vm_hwm, kernel_threads = status_metrics
            statm = (proc / "statm").read_text(encoding="ascii")
            statm_fields = statm.split()
            if len(statm_fields) < 2:
                if discard_post_drain_exit_or_fail_premature():
                    continue
                raise RuntimeError("invalid /proc statm")
            try:
                statm_resident = int(statm_fields[1]) * page_size
            except ValueError as error:
                if discard_post_drain_exit_or_fail_premature():
                    continue
                raise RuntimeError("invalid /proc statm") from error
            descriptor_partition = fd_partition()
            if descriptor_partition is None:
                continue
            fd_count, control_fd_count, non_control_fd_count = descriptor_partition
            task_count = len(os.listdir(proc / "task"))
            if task_count != kernel_threads:
                if discard_post_drain_exit_or_fail_premature():
                    continue
                raise RuntimeError("/proc task count differs from Threads")
            phase_epoch, phase, *logical_counts = descriptor_before
            smaps = None
            if phase_epoch != last_phase_epoch:
                smaps = (proc / "smaps_rollup").read_text(encoding="ascii")
            descriptor_after = read_phase_descriptor()
            if descriptor_after != descriptor_before:
                continue
            if process_exited():
                if sampler_drained_ready:
                    continue
                raise RuntimeError(
                    "measurement process exited during metric collection"
                )
            tsv.write(
                f"{monotonic_ns}\t{phase_epoch}\t{phase}\t"
                + "\t".join(str(count) for count in logical_counts)
                + f"\t{vm_rss}\t{vm_hwm}\t{fd_count}\t"
                f"{control_fd_count}\t{non_control_fd_count}\t{kernel_threads}\t"
                f"{statm_resident}\n"
            )
            if not sampler_idle_ready:
                if phase != "idle":
                    raise RuntimeError(
                        "measurement left idle before sampler baseline was ready"
                    )
                idle_sample_count += 1
                if idle_sample_count >= minimum_baseline_samples:
                    tsv.flush()
                    publish_control_file("sampler-idle-ready")
                    sampler_idle_ready = True
            if phase == "drained" and not sampler_drained_ready:
                drained_sample_count += 1
                if drained_sample_count >= minimum_baseline_samples:
                    tsv.flush()
                    publish_control_file("sampler-drained-ready")
                    sampler_drained_ready = True
            if phase_epoch != last_phase_epoch:
                if smaps is None:
                    raise RuntimeError("missing raw metric snapshot")
                raw.write(
                    f"===== phase={phase} phase_epoch={phase_epoch} "
                    f"monotonic_ns={monotonic_ns} =====\n"
                )
                raw.write("[status]\n")
                raw.write(status)
                raw.write("[statm]\n")
                raw.write(statm)
                raw.write("[smaps_rollup]\n")
                raw.write(smaps)
                last_phase_epoch = phase_epoch
        except (OSError, ProcessLookupError) as error:
            if is_proc_read_error(error) and process_exited(interval):
                if sampler_drained_ready:
                    time.sleep(interval)
                    continue
                raise RuntimeError(
                    "measurement process exited during metric collection"
                ) from error
            raise
        time.sleep(interval)
os.close(pidfd)
PY
    SAMPLER_PID=$!
}

run_one() {
    local load=$1
    local repetition=$2
    local run_dir="$OUTPUT_DIR/load-$(printf '%03d' "$load")"
    local stem="$run_dir/run-$(printf '%02d' "$repetition")"
    local control_dir="$TARGET_DIR/control-${load}-${repetition}"
    mkdir -p -- "$run_dir" "$control_dir"
    printf 'tls_resource_measure --channels %s --control-dir [ephemeral-control]\n' \
        "$load" >"$stem.command.txt"

    set +e
    LC_ALL=C /usr/bin/time -v -o "$stem.time-v.txt" \
        env -u SSLKEYLOGFILE RUST_BACKTRACE=0 \
        "$BINARY" --channels "$load" --control-dir "$control_dir" \
        >"$stem.harness.txt" 2>&1 &
    TIME_PID=$!
    set -e

    wait_for_file "$control_dir/pid" "$TIME_PID" "measurement PID"
    HARNESS_PID=$(<"$control_dir/pid")
    [[ $HARNESS_PID =~ ^[1-9][0-9]*$ ]] || {
        printf 'measurement example published an invalid PID\n' >&2
        return 1
    }
    wait_for_file "$control_dir/idle-ready" "$TIME_PID" "idle barrier"
    start_proc_sampler "$HARNESS_PID" "$control_dir" \
        "$stem.proc.tsv" "$stem.proc-raw.txt" "$stem.sampler.txt"
    wait_for_file "$control_dir/sampler-idle-ready" "$SAMPLER_PID" \
        "five stable idle samples"
    touch "$control_dir/start"
    wait_for_file "$control_dir/server-handshaking-ready" "$TIME_PID" \
        "concurrent server-handshake barrier"
    sleep "$HANDSHAKE_HOLD_SECONDS"
    touch "$control_dir/continue-client-handshaking"
    wait_for_file "$control_dir/client-handshaking-ready" "$TIME_PID" \
        "concurrent client-handshake barrier"
    sleep "$HANDSHAKE_HOLD_SECONDS"
    touch "$control_dir/continue-active"
    wait_for_file "$control_dir/ready" "$TIME_PID" "active barrier"
    sleep "$ACTIVE_HOLD_SECONDS"
    touch "$control_dir/stop"
    wait_for_file "$control_dir/drained-ready" "$TIME_PID" "drained barrier"
    wait_for_file "$control_dir/sampler-drained-ready" "$SAMPLER_PID" \
        "five stable drained samples"
    cp -- "$control_dir/logical.tsv" "$stem.logical.tsv"
    touch "$control_dir/finish"

    set +e
    wait "$TIME_PID"
    local exit_code=$?
    set -e
    TIME_PID=
    HARNESS_PID=
    printf '%s\n' "$exit_code" >"$stem.exit.txt"

    set +e
    wait "$SAMPLER_PID"
    local sampler_status=$?
    set -e
    SAMPLER_PID=
    if ((sampler_status != 0)); then
        printf 'the /proc sampler failed for load %s repetition %s\n' \
            "$load" "$repetition" >&2
        return 1
    fi
    if ((exit_code != 0)); then
        printf 'measurement failed for load %s repetition %s\n' \
            "$load" "$repetition" >&2
        return 1
    fi
    rm -rf -- "$control_dir"
}

for load in "${LOADS[@]}"; do
    for repetition in "${REPETITIONS[@]}"; do
        run_one "$load" "$repetition"
    done
done

RUNTIME_COMMIT=$RUNTIME_COMMIT \
RUNTIME_TREE=$RUNTIME_TREE \
CARGO_LOCK_SHA256=$CARGO_LOCK_SHA256 \
BINARY_SHA256=$BINARY_SHA256 \
RUNNER_SHA256=$RUNNER_SHA256 \
ANALYZER_SHA256=$ANALYZER_SHA256 \
CONTROL_FD_TRANSIENT_DELTA_CEILING=$CONTROL_FD_TRANSIENT_DELTA_CEILING \
python3 - "$OUTPUT_DIR" <<'PY'
from __future__ import annotations

import csv
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
projection_fields = (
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
projections: tuple[str, ...] | None = None
for logical in sorted(root.glob("load-*/run-*.logical.tsv")):
    with logical.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    if not rows:
        raise SystemExit(f"empty logical evidence: {logical}")
    for row in rows:
        current = tuple(row[field] for field in projection_fields)
        if projections is None:
            projections = current
        elif current != projections:
            raise SystemExit("measurement projections differ between logical rows")
if projections is None:
    raise SystemExit("no logical evidence")
projection = dict(zip(projection_fields, projections, strict=True))
fields = (
    ("contract_version", "4"),
    ("runtime_commit", os.environ["RUNTIME_COMMIT"]),
    ("runtime_tree", os.environ["RUNTIME_TREE"]),
    ("cargo_lock_sha256", os.environ["CARGO_LOCK_SHA256"]),
    ("binary_sha256", os.environ["BINARY_SHA256"]),
    ("runner_sha256", os.environ["RUNNER_SHA256"]),
    ("analyzer_sha256", os.environ["ANALYZER_SHA256"]),
    ("profile", "release"),
    ("loads", "0,32,128"),
    ("repetitions", "3"),
    ("rss_unit", "bytes"),
    ("phase_descriptor_semantics", "atomic_epoch_phase_logical_counts"),
    ("minimum_binding_phase_samples", "20"),
    ("minimum_baseline_phase_samples", "5"),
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
    (
        "control_fd_transient_delta_ceiling",
        os.environ["CONTROL_FD_TRANSIENT_DELTA_CEILING"],
    ),
    ("configured_max_channels", "128"),
    *((field, projection[field]) for field in projection_fields),
)
(root / "manifest.tsv").write_text(
    "".join(f"{key}\t{value}\n" for key, value in fields),
    encoding="utf-8",
)
PY

python3 "$ANALYZER" assemble "$OUTPUT_DIR" >"$OUTPUT_DIR/analysis.txt"
printf 'utc_finished=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
    >>"$OUTPUT_DIR/host.txt"
(
    cd "$OUTPUT_DIR"
    find . -type f ! -name SHA256SUMS -printf '%P\0' |
        sort -z |
        xargs -0 sha256sum >SHA256SUMS
)
python3 "$ANALYZER" validate "$OUTPUT_DIR"
printf 'release measurement evidence: %s\n' "$OUTPUT_DIR"
