#!/usr/bin/env python3
"""Keep the live C05 upgrade core and its mandatory allocations bounded."""

import os
import pathlib
import re
import sys


ROOT = pathlib.Path(os.environ.get("UPGRADE_OWNERSHIP_ROOT", pathlib.Path(__file__).resolve().parent.parent))
SOURCE = ROOT / "crates/http-access-runtime/src"
RUNTIME = SOURCE / "upgrade_runtime.rs"
RELAY = SOURCE / "upgrade_relay.rs"
CAPACITY = SOURCE / "upgrade_relay/capacity.rs"
LIB = SOURCE / "lib.rs"
DORMANCY_EXPECTATION = """#[cfg_attr(
    not(test),
    expect(dead_code, reason = "C04 core is dormant until C05 atomic adoption")
)]
"""
DIRECT_ALLOCATION = re.compile(
    r"\bVec::(?:new|with_capacity)\s*\(|\bvec!\s*\[|\.to_vec\s*\(|\.collect\s*::\s*<\s*Vec"
)
WHOLE_STREAM_READ = re.compile(r"\.read_to_(?:end|string)\s*\(")
EXACT_RETAINED_CAPACITY = re.compile(
    r"\ballocation\s*\.\s*capacity\s*\(\s*\)\s*!=\s*bytes\b"
)


def fail(message: str) -> None:
    print(f"P11 C04 upgrade ownership violation: {message}", file=sys.stderr)
    raise SystemExit(1)


def read(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        fail(f"cannot read {path.relative_to(ROOT)}: {error}")


def production(source: str) -> str:
    # Capacity helpers live between test modules: splitting at the first cfg
    # would silently exclude production code. Skip balanced modules while
    # treating comments/string/character literals as opaque tokens.
    module = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{")
    tokens = re.compile(r'''//[^\n]*|/\*.*?\*/|r(#{0,})".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'|[{}]''', re.S)
    while match := module.search(source):
        depth = 1
        for token in tokens.finditer(source, match.end()):
            if token.group() == "{":
                depth += 1
            elif token.group() == "}":
                depth -= 1
                if depth == 0:
                    source = source[:match.start()] + source[token.end():]
                    break
        else:
            fail("cannot delimit upgrade test module")
    return source


def validate_allocation_helpers(text: str, names: dict[str, str]) -> None:
    for name, visibility in sorted(names.items()):
        match = re.search(
            rf"(?m)^{re.escape(visibility)}fn\s+{re.escape(name)}\s*\([^)]*\)[^{{]*\{{",
            text,
        )
        if not match:
            fail(f"missing reservation-owned allocation helper {name}")
        depth = 1
        index = match.end()
        while index < len(text) and depth:
            depth += (text[index] == "{") - (text[index] == "}")
            index += 1
        if depth:
            fail(f"cannot parse reservation-owned allocation helper {name}")
        body = text[match.start():index]
        if "try_reserve_exact" not in body or "UpgradeAdmissionError::AllocationFailed" not in body:
            fail(f"allocation helper {name} is not exact and admission-owned")
        if not EXACT_RETAINED_CAPACITY.search(body):
            fail(
                f"allocation helper {name} must reject retained capacity unequal to requested bytes"
            )
        if len(DIRECT_ALLOCATION.findall(body)) != 1:
            fail(f"allocation helper {name} must construct exactly one owned arena buffer")


runtime = production(read(RUNTIME))
relay = production(read(RELAY))
lib = read(LIB)

if DORMANCY_EXPECTATION in lib:
    fail("obsolete C04 dormancy expectation must not guard the live C05 core")
for module in ("upgrade_relay", "upgrade_runtime"):
    if len(re.findall(rf"(?m)^mod\s+{module}\s*;\s*$", lib)) != 1:
        fail(f"C05 must retain exactly one live module declaration for {module}")

if len(re.findall(r"(?m)^mod\s+capacity\s*;\s*$", relay)) != 1:
    fail("relay must retain exactly one bounded capacity child module")
for path in (RELAY, CAPACITY):
    source = production(read(path))
    match = WHOLE_STREAM_READ.search(source)
    if match:
        line = source.count("\n", 0, match.start()) + 1
        fail(f"whole-stream relay read is forbidden in {path.relative_to(ROOT)}:{line}")
    match = DIRECT_ALLOCATION.search(source)
    if match:
        line = source.count("\n", 0, match.start()) + 1
        fail(f"independent relay allocation is forbidden in {path.relative_to(ROOT)}:{line}: {match.group(0)}")

validate_allocation_helpers(
    runtime,
    {
        "allocate_initialized": "pub(super) ",
        "allocate_capacity": "pub(super) ",
    },
)

print("P11 C05 upgrade core is live and mandatory allocation construction is reservation-owned")
