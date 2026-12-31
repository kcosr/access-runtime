#!/usr/bin/env python3
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FORBIDDEN = re.compile(
    r"acl[-_]proxy|agent[-_]access[-_]broker|aw[-_]gateway|"
    r"AuthoringConfig|StaticProductConfig|ReloadableProductSnapshot"
)

failed = False
source_roots = (ROOT / "crates", ROOT / "fixtures" / "consumer-harness")
for path in sorted(path for source_root in source_roots for path in source_root.rglob("*")):
    if not path.is_file() or "target" in path.parts:
        continue
    text = path.read_bytes().decode("utf-8", errors="replace")
    for line_number, line in enumerate(text.splitlines(), 1):
        if FORBIDDEN.search(line):
            failed = True
            relative = path.relative_to(ROOT)
            print(f"product boundary violation: {relative}:{line_number}", file=sys.stderr)

if failed:
    sys.exit(1)
print("product boundary check passed")
