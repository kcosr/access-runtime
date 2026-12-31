#!/usr/bin/env python3
from collections.abc import Iterator
import os
import pathlib
import re
import stat
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FORBIDDEN_SUFFIXES = {".key", ".p12", ".pfx", ".pem"}
PATTERNS = (
    re.compile(r"-----BEGIN (?:[A-Z0-9][A-Z0-9 -]* )?PRIVATE KEY(?: BLOCK)?-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[opusr]_[A-Za-z0-9]{24,}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|password|secret|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
)
EXCLUDED_SOURCE_DIRECTORIES = {
    pathlib.Path(".git"),
    pathlib.Path("target"),
    pathlib.Path("fixtures/consumer-harness/target"),
    pathlib.Path("third_party/hyper/target"),
}


def fail_walk(error: OSError) -> None:
    print(f"cannot enumerate source files: {error}", file=sys.stderr)
    raise SystemExit(1)


def repository_entries(root: pathlib.Path) -> Iterator[tuple[pathlib.Path, int]]:
    for directory, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=fail_walk
    ):
        parent = pathlib.Path(directory)
        retained_directories = []
        for name in sorted(directories, key=os.fsencode):
            path = parent / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                yield path, mode
                continue
            relative = path.relative_to(root)
            if (
                relative in EXCLUDED_SOURCE_DIRECTORIES
                or relative.name == "__pycache__"
            ):
                continue
            retained_directories.append(name)
        directories[:] = retained_directories
        for filename in sorted(filenames, key=os.fsencode):
            path = parent / filename
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                yield path, mode

failed = False
for path, mode in repository_entries(ROOT):
    relative = path.relative_to(ROOT)
    if relative.suffix.lower() in FORBIDDEN_SUFFIXES or relative.name == ".env":
        failed = True
        print(f"secret-bearing file type is forbidden: {relative}", file=sys.stderr)
        continue
    if stat.S_ISLNK(mode):
        continue
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    for line_number, line in enumerate(text.splitlines(), 1):
        if any(pattern.search(line) for pattern in PATTERNS):
            failed = True
            print(f"possible secret: {relative}:{line_number}", file=sys.stderr)

if failed:
    sys.exit(1)
print("source-file secret scan passed")
