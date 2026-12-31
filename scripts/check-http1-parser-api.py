#!/usr/bin/env python3
"""Enforce the qualified, non-leaking C05 HTTP/1 parser facade."""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIB = ROOT / "crates/http-access-runtime/src/lib.rs"
HTTP1 = ROOT / "crates/http-access-runtime/src/http1"

EXPECTED = {
    "BodyFramer",
    "BodyFraming",
    "BodyProgress",
    "ContentType",
    "FramingError",
    "FramingProcessError",
    "HeadError",
    "HeadParse",
    "MAX_CHUNK_LINE_BYTES",
    "MAX_FIELD_LINE_BYTES",
    "MAX_HEADER_FIELDS",
    "MAX_REQUEST_TARGET_BYTES",
    "PARSER_STORE_BYTES",
    "ParserStore",
    "ParserStoreAllocationError",
    "ParserStoreError",
    "RequestHead",
    "RequestMethod",
    "RequestTarget",
    "ResponseHead",
    "parse_request_head",
    "parse_request_head_with_fields",
    "parse_response_head",
}


def fail(message: str) -> None:
    print(f"P11 C05 HTTP/1 parser API violation: {message}", file=sys.stderr)
    raise SystemExit(1)


lib = LIB.read_text(encoding="utf-8")
if lib.count("pub mod http1;") != 1:
    fail("the runtime must expose exactly one qualified http1 module")
if re.search(r"pub\s+use\s+(?:crate::)?http1(?:::|\s*\{)", lib):
    fail("HTTP/1 parser items must not be re-exported at the crate root")

module = (HTTP1 / "mod.rs").read_text(encoding="utf-8")
for owner in ("framing", "head", "store"):
    if not re.search(rf"(?m)^mod {owner};$", module):
        fail(f"{owner} must remain a private implementation module")
    if re.search(rf"(?m)^pub(?:\([^)]*\))?\s+mod {owner};$", module):
        fail(f"{owner} implementation module must not be public")

exported = set()
for block in re.findall(r"pub use \w+::\{(.*?)\};", module, re.S):
    for item in block.split(","):
        name = item.strip()
        if name:
            exported.add(name.split(" as ")[-1].strip())
if exported != EXPECTED:
    fail(f"qualified facade must be exactly {sorted(EXPECTED)!r}, found {sorted(exported)!r}")
if " as " in module:
    fail("parser facade aliases are forbidden")

store = (HTTP1 / "store.rs").read_text(encoding="utf-8")
parser_struct = re.search(r"pub struct ParserStore\s*\{(.*?)\n\}", store, re.S)
if parser_struct is None:
    fail("ParserStore definition is missing")
if re.search(r"(?m)^\s*pub(?:\([^)]*\))?\s+\w+\s*:", parser_struct.group(1)):
    fail("ParserStore fields must remain private")

dev_helpers = set(
    re.findall(
        r'#\[cfg\(any\(test, feature = "dev-harness"\)\)\]\s*'
        r'(?:#\[[^\n]+\]\s*)*pub fn (\w+)',
        store,
    )
)
expected_helpers = {"append", "capacity", "moved_bytes", "storage_is_zeroed", "zeroized_bytes"}
if dev_helpers != expected_helpers:
    fail(f"development helpers must be exactly {sorted(expected_helpers)!r}, found {sorted(dev_helpers)!r}")
for helper in dev_helpers:
    signature = re.search(rf"pub fn {helper}\s*\([^)]*\)\s*(?:->\s*([^\{{]+))?\{{", store)
    if signature is None:
        fail(f"cannot inspect development helper {helper}")
    result = signature.group(1) or ""
    if "[u8]" in result or "Vec<" in result or "Box<" in result:
        fail(f"development helper {helper} must not expose backing bytes")
if re.search(r"pub fn \w*(?:backing|storage|complete)\w*\s*\([^)]*\)\s*->\s*&", store):
    fail("no public backing-storage borrow is permitted")

print("P11 C05 qualified HTTP/1 parser API gate passed")
