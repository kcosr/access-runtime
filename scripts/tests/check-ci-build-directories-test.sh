#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/ci-build-directories-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/ci.yml"
cp "$ROOT/.github/workflows/ci.yml" "$BASELINE"

runner() {
    ACCESS_RUNTIME_CI_WORKFLOW=$1 "$ROOT/scripts/check-ci-build-directories.py"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'CI build-directory check passed' "$TEST_ROOT/pass.log"

expect_failure() {
    local workflow=$1
    local description=$2
    local expected=$3
    if runner "$workflow" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    if ! grep -Fq -- "$expected" "$TEST_ROOT/failure.log"; then
        printf '%s failed for the wrong reason; expected: %s\n' \
            "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    fi
}

mutate() {
    local name=$1
    cp "$BASELINE" "$TEST_ROOT/$name.yml"
    printf '%s' "$TEST_ROOT/$name.yml"
}

shared=$(mutate shared-directory)
sed -i \
    's#access-runtime-repository-target#access-runtime-gate-r-target#g' \
    "$shared"
expect_failure "$shared" 'shared build directory' \
    'expected exactly one exact repository build block; found 0'

missing_gate_cleanup=$(mutate missing-gate-cleanup)
sed -i '/      - name: Clear Gate R build directory/,+7d' \
    "$missing_gate_cleanup"
expect_failure "$missing_gate_cleanup" 'missing Gate R cleanup' \
    'expected exactly one exact Gate R cleanup block; found 0'

authoritative_cleanup=$(mutate authoritative-cleanup)
sed -i '/      - name: Clear Gate R build directory/,+7{/        continue-on-error: true/d;}' \
    "$authoritative_cleanup"
expect_failure "$authoritative_cleanup" 'authoritative Gate R cleanup' \
    'expected exactly one exact Gate R cleanup block; found 0'

conditional_cleanup=$(mutate conditional-cleanup)
sed -i '/      - name: Clear repository build directory/,+7{/        if: always()/d;}' \
    "$conditional_cleanup"
expect_failure "$conditional_cleanup" 'conditional repository cleanup' \
    'expected exactly one exact repository cleanup block; found 0'

debug_heavy_repository=$(mutate debug-heavy-repository)
sed -i '/          CARGO_PROFILE_DEV_DEBUG: "0"/d' \
    "$debug_heavy_repository"
expect_failure "$debug_heavy_repository" 'debug-heavy repository build' \
    'expected exactly one exact repository build block; found 0'

unmeasured_gate=$(mutate unmeasured-gate)
python3 - "$unmeasured_gate" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
line = '          du -sh "$CARGO_TARGET_DIR" 2>/dev/null || true\n'
if text.count(line) != 2:
    raise SystemExit("disk measurement marker is not unique to both phases")
path.write_text(text.replace(line, "", 1), encoding="utf-8")
PY
expect_failure "$unmeasured_gate" 'unmeasured Gate R build' \
    'expected exactly one exact Gate R cleanup block; found 0'

misordered=$(mutate misordered)
python3 - "$misordered" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
gate = text.index("      - name: Gate R\n")
cleanup = text.index("      - name: Clear Gate R build directory\n")
repository = text.index("      - name: Repository policy and portability checks\n")
gate_block = text[gate:cleanup]
cleanup_block = text[cleanup:repository]
path.write_text(
    text[:gate] + cleanup_block + gate_block + text[repository:],
    encoding="utf-8",
)
PY
expect_failure "$misordered" 'misordered Gate R cleanup' \
    'CI build and cleanup blocks must be ordered'

printf 'CI build-directory mutation tests passed\n'
