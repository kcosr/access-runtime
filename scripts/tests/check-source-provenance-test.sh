#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
GATE="$ROOT/scripts/check-source-provenance.py"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/access-runtime-provenance.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT

mkdir -p "$TMP/baseline"
cp "$ROOT/PROVENANCE.md" "$TMP/baseline/"
"$GATE" --root "$TMP/baseline"

expect_rejected() {
    local name=$1
    local marker=$2
    local fixture="$TMP/$name"
    mkdir -p "$fixture"
    cp "$ROOT/PROVENANCE.md" "$fixture/"
    python3 - "$fixture/PROVENANCE.md" "$marker" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
marker = sys.argv[2]
text = path.read_text(encoding="utf-8")
if text.count(marker) != 1:
    raise SystemExit(f"mutation marker is not unique: {marker!r}")
path.write_text(text.replace(marker, "REMOVED-PROVENANCE-MARKER", 1), encoding="utf-8")
PY
    if "$GATE" --root "$fixture" >"$fixture.out" 2>&1; then
        printf 'source provenance mutation unexpectedly passed: %s\n' "$name" >&2
        exit 1
    fi
}

expect_block_marker_rejected() {
    local name=$1
    local heading=$2
    local marker=$3
    local fixture="$TMP/$name"
    mkdir -p "$fixture"
    cp "$ROOT/PROVENANCE.md" "$fixture/"
    python3 - "$fixture/PROVENANCE.md" "$heading" "$marker" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
heading = sys.argv[2]
marker = sys.argv[3]
text = path.read_text(encoding="utf-8")
match = re.search(rf"(?m)^### {re.escape(heading)}$", text)
if match is None:
    raise SystemExit(f"missing mutation heading: {heading!r}")
following = re.search(r"(?m)^#{1,3} ", text[match.end():])
end = match.end() + following.start() if following else len(text)
block = text[match.end():end]
if block.count(marker) != 1:
    raise SystemExit(f"block mutation marker is not unique: {marker!r}")
mutated = block.replace(marker, "REMOVED-PROVENANCE-MARKER", 1)
path.write_text(text[:match.end()] + mutated + text[end:], encoding="utf-8")
PY
    if "$GATE" --root "$fixture" >"$fixture.out" 2>&1; then
        printf 'source provenance block mutation unexpectedly passed: %s\n' "$name" >&2
        exit 1
    fi
}

required_markers=(
    '### Managed MITM and inbound TLS'
    '### Upgrade runtime and WebSocket relay'
    '### Listener, serving, and concrete HTTP ownership'
    '### Product-neutral ordered ACL contract'
    '### Product-neutral credential material contract'
    '### Shared TLS client trust'
    '- Implementation commit: `4ff84f17a0a9c2e89f6973f99fc62ba8c0362f88`'
    '- Implementation commit: `7f79dbce0f35d0dc00f3a8bda5b26c3f8139a4a6`'
    '- Product behavior oracle commit: `71ac9467e4653c0f7c1ac12f2b001c82d1a2c41e`'
    '- Product behavior oracle commit: `a0d728ad5df27979aa096113579343f354adb880`'
    '- Destination: `crates/http-access-mitm/src/`'
    '- Destination: `crates/http-access-policy-acl/`'
    '- Destination: `crates/credential-core/`'
    '- Phase: shared TLS client trust T01'
)
for index in "${!required_markers[@]}"; do
    expect_rejected "required-$index" "${required_markers[$index]}"
done

for heading in \
    'Managed MITM and inbound TLS' \
    'Upgrade runtime and WebSocket relay' \
    'Listener, serving, and concrete HTTP ownership'; do
    expect_block_marker_rejected \
        "source-${heading// /-}" \
        "$heading" \
        '- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`'
done

coverage=(
    access-async-contracts
    access-execution-context
    access-flow
    access-flow-conformance
    access-flow-relay
    access-flow-tls
    access-flow-unix
    access-identity
    access-processor-conformance
    access-processor-protocol
    access-processor-sdk
    access-rpc-framing
    access-rpc-session
    access-tls-trust
    access-tls-trust/platform-windows
    credential-core
    http-access-conformance
    http-access-mitm
    http-access-policy-acl
    http-access-redaction
    http-access-runtime
    http-access-types
    http-access-url
)
for name in "${coverage[@]}"; do
    expect_rejected "coverage-$name" "- \`crates/$name\`:"
done

printf 'source provenance mutation suite passed\n'
