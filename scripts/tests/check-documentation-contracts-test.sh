#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/documentation-contracts-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

baseline="$TEST_ROOT/baseline"
mkdir -p "$baseline/docs" "$baseline/scripts" "$baseline/crates/http-access-types/src"
cp "$SOURCE_ROOT/scripts/check-documentation-contracts.sh" "$baseline/scripts/"
cp "$SOURCE_ROOT/docs/routing.md" "$baseline/docs/"
cp "$SOURCE_ROOT/crates/http-access-types/src/plan.rs" \
    "$baseline/crates/http-access-types/src/"

runner() {
    ACCESS_RUNTIME_DOCUMENTATION_ROOT=$1 "$1/scripts/check-documentation-contracts.sh"
}

expect_failure() {
    local root=$1 description=$2 expected=$3
    if runner "$root" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    if ! grep -Fq -- "$expected" "$TEST_ROOT/failure.log"; then
        printf '%s failed for the wrong reason; expected: %s\n' "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    fi
}

portable_sed() {
    local expression=$1 file=$2
    local temporary="$file.tmp"
    sed "$expression" "$file" >"$temporary"
    mv "$temporary" "$file"
}

runner "$baseline" >"$TEST_ROOT/pass.log"
grep -Fq 'documentation contracts passed' "$TEST_ROOT/pass.log"

stale_docs="$TEST_ROOT/stale-docs"
cp -R "$baseline" "$stale_docs"
portable_sed 's#access-runtime/plan-binding/v7#access-runtime/plan-binding/v6#' \
    "$stale_docs/docs/routing.md"
expect_failure "$stale_docs" 'stale documented plan domain' \
    'documented plan-binding domain access-runtime/plan-binding/v6 differs from source domain access-runtime/plan-binding/v7'

missing_docs="$TEST_ROOT/missing-docs"
cp -R "$baseline" "$missing_docs"
mv "$missing_docs/docs/routing.md" "$missing_docs/README.md"
expect_failure "$missing_docs" 'plan domain outside its contract page' \
    'expected exactly one documented plan-binding domain'

duplicate_docs="$TEST_ROOT/duplicate-docs"
cp -R "$baseline" "$duplicate_docs"
portable_sed 's#`access-runtime/plan-binding/v7`#& and &#' "$duplicate_docs/docs/routing.md"
expect_failure "$duplicate_docs" 'duplicate plan domains on one line' \
    'found 2'

changed_source="$TEST_ROOT/changed-source"
cp -R "$baseline" "$changed_source"
portable_sed 's#access-runtime/plan-binding/v7\\0#access-runtime/plan-binding/v8\\0#' \
    "$changed_source/crates/http-access-types/src/plan.rs"
expect_failure "$changed_source" 'changed source plan domain' \
    'documented plan-binding domain access-runtime/plan-binding/v7 differs from source domain access-runtime/plan-binding/v8'

comment_spoof="$TEST_ROOT/comment-spoof"
cp -R "$baseline" "$comment_spoof"
portable_sed 's#access-runtime/plan-binding/v7\\0#access-runtime/plan-binding/v8\\0#' \
    "$comment_spoof/crates/http-access-types/src/plan.rs"
printf '%s\n' '// const PLAN_BINDING_DOMAIN: &[u8] = b"access-runtime/plan-binding/v7\0";' \
    >>"$comment_spoof/crates/http-access-types/src/plan.rs"
expect_failure "$comment_spoof" 'comment-spoofed source plan domain' \
    'documented plan-binding domain access-runtime/plan-binding/v7 differs from source domain access-runtime/plan-binding/v8'

detached_use="$TEST_ROOT/detached-use"
cp -R "$baseline" "$detached_use"
portable_sed 's#CanonicalEncoder::new(PLAN_BINDING_DOMAIN)#CanonicalEncoder::new(b"access-runtime/plan-binding/v8\\0")#' \
    "$detached_use/crates/http-access-types/src/plan.rs"
expect_failure "$detached_use" 'detached plan domain constant' \
    'expected the canonical plan encoder to use PLAN_BINDING_DOMAIN exactly once; found 0 uses'

block_comment_spoof="$TEST_ROOT/block-comment-spoof"
cp -R "$baseline" "$block_comment_spoof"
portable_sed 's#CanonicalEncoder::new(PLAN_BINDING_DOMAIN)#CanonicalEncoder::new(b"access-runtime/plan-binding/v7\\0")#' \
    "$block_comment_spoof/crates/http-access-types/src/plan.rs"
printf '%s\n' '/*' \
    '    let mut encoder = CanonicalEncoder::new(PLAN_BINDING_DOMAIN);' \
    '*/' >>"$block_comment_spoof/crates/http-access-types/src/plan.rs"
expect_failure "$block_comment_spoof" 'block-comment-spoofed plan encoder' \
    'expected the canonical plan encoder to use PLAN_BINDING_DOMAIN exactly once; found 0 uses'

printf 'documentation contract mutation tests passed (7 mutations)\n'
