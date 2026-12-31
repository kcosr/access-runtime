#!/usr/bin/env python3
"""Exercise sampler shutdown against an intentionally unreaped child."""

from __future__ import annotations

import csv
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent.parent
RUNNER = ROOT / "scripts/measure-access-flow-tls-resources.sh"
COUNT_FIELDS = 11


def sampler_source() -> str:
    source = RUNNER.read_text(encoding="utf-8")
    marker = "<<'PY' &\n"
    if source.count(marker) != 1:
        raise AssertionError("runner does not contain exactly one sampler")
    block = source.split(marker, 1)[1]
    return block.split("\nPY\n", 1)[0]


def publish_phase(control: Path, epoch: int, phase: str) -> None:
    temporary = control / "phase.test.tmp"
    temporary.write_text(
        f"{epoch}\t{phase}\t" + "\t".join("0" for _ in range(COUNT_FIELDS)) + "\n",
        encoding="ascii",
    )
    os.replace(temporary, control / "phase")


def wait_for(path: Path, owner: subprocess.Popen[str], description: str) -> None:
    deadline = time.monotonic() + 5
    while not path.is_file():
        status = owner.poll()
        if status is not None:
            _, error = owner.communicate()
            raise AssertionError(
                f"sampler exited {status} before {description}: {error}"
            )
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {description}")
        time.sleep(0.005)


def process_state(pid: int) -> str | None:
    try:
        stat = (Path("/proc") / str(pid) / "stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    _, separator, suffix = stat.rpartition(") ")
    if not separator or not suffix:
        raise AssertionError("child /proc stat is malformed")
    return suffix[0]


def wait_for_zombie(pid: int) -> None:
    deadline = time.monotonic() + 5
    while process_state(pid) != "Z":
        if time.monotonic() >= deadline:
            raise AssertionError("short-lived child did not become an unreaped zombie")
        time.sleep(0.005)


def run_unreaped_child(root: Path, attempt: int) -> None:
    control = root / f"control-{attempt}"
    control.mkdir()
    proc_tsv = root / f"proc-{attempt}.tsv"
    proc_raw = root / f"proc-raw-{attempt}.txt"
    exit_child = root / f"exit-child-{attempt}"
    publish_phase(control, 1, "idle")

    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import pathlib,sys,time\n"
                "marker=pathlib.Path(sys.argv[1])\n"
                "while not marker.exists(): time.sleep(0.001)\n"
            ),
            str(exit_child),
        ],
        text=True,
    )
    sampler = subprocess.Popen(
        [
            sys.executable,
            "-c",
            sampler_source(),
            str(child.pid),
            str(control),
            str(proc_tsv),
            str(proc_raw),
            "0.002",
            "5",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for(control / "sampler-idle-ready", sampler, "idle readiness")
        publish_phase(control, 9, "drained")
        (control / "drained-ready").touch()
        wait_for(
            control / "sampler-drained-ready",
            sampler,
            "drained readiness",
        )
        exit_child.touch()
        wait_for_zombie(child.pid)
        time.sleep(0.02)
        if sampler.poll() is not None:
            _, error = sampler.communicate()
            raise AssertionError(
                "sampler did not wait for finish after target became a zombie: "
                f"{error}"
            )
        (control / "finish").touch()
        _, error = sampler.communicate(timeout=5)
        if sampler.returncode != 0:
            raise AssertionError(
                f"sampler rejected valid post-drain zombie exit: {error}"
            )
        if child.wait(timeout=5) != 0:
            raise AssertionError("short-lived child did not exit successfully")
    finally:
        if sampler.poll() is None:
            sampler.kill()
            sampler.wait()
        if child.poll() is None:
            child.kill()
            child.wait()

    with proc_tsv.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    drained = [row for row in rows if row["phase"] == "drained"]
    if len(drained) < 5 or rows[-1]["phase"] != "drained":
        raise AssertionError("sampler did not retain a well-formed final drained row")


def run_premature_exit(root: Path) -> None:
    control = root / "premature-control"
    control.mkdir()
    exit_child = root / "premature-exit-child"
    publish_phase(control, 1, "idle")
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import pathlib,sys,time\n"
                "marker=pathlib.Path(sys.argv[1])\n"
                "while not marker.exists(): time.sleep(0.001)\n"
            ),
            str(exit_child),
        ],
        text=True,
    )
    sampler = subprocess.Popen(
        [
            sys.executable,
            "-c",
            sampler_source(),
            str(child.pid),
            str(control),
            str(root / "premature-proc.tsv"),
            str(root / "premature-proc-raw.txt"),
            "0.002",
            "5",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for(control / "sampler-idle-ready", sampler, "premature idle readiness")
        exit_child.touch()
        _, error = sampler.communicate(timeout=5)
        if sampler.returncode == 0 or (
            "exited before drained sampling" not in error
            and "exited during metric collection" not in error
        ):
            raise AssertionError(
                "premature-exit-is-rejected regression failed: "
                f"status={sampler.returncode} stderr={error}"
            )
        if child.wait(timeout=5) != 0:
            raise AssertionError("premature child did not exit successfully")
    finally:
        if sampler.poll() is None:
            sampler.kill()
            sampler.wait()
        if child.poll() is None:
            child.kill()
            child.wait()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tls-sampler-lifecycle.") as temporary:
        root = Path(temporary)
        for attempt in range(12):
            run_unreaped_child(root, attempt)
        run_premature_exit(root)

    print("RT02 TLS sampler unreaped-short-lived-child test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
