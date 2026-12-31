#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d)
trap 'rm -rf -- "$TEST_ROOT"' EXIT

make_fixture() {
    rm -rf -- "$TEST_ROOT/case"
    mkdir -p "$TEST_ROOT/case/scripts" "$TEST_ROOT/case/crates/http-access-runtime/src"
    cp "$SOURCE_ROOT/scripts/check-http1-parser-api.py" "$TEST_ROOT/case/scripts/"
    cp -R "$SOURCE_ROOT/crates/http-access-runtime/src/http1" \
        "$TEST_ROOT/case/crates/http-access-runtime/src/"
    cp "$SOURCE_ROOT/crates/http-access-runtime/src/lib.rs" \
        "$TEST_ROOT/case/crates/http-access-runtime/src/"
}

expect_failure() {
    local label=$1 expected=$2
    if output=$("$TEST_ROOT/case/scripts/check-http1-parser-api.py" 2>&1); then
        printf 'mutation unexpectedly passed: %s\n' "$label" >&2
        exit 1
    fi
    grep -Fq -- "$expected" <<<"$output" || {
        printf 'mutation %s failed for the wrong reason:\n%s\n' "$label" "$output" >&2
        exit 1
    }
}

make_fixture
"$TEST_ROOT/case/scripts/check-http1-parser-api.py" >/dev/null

make_fixture
printf '\npub use http1::ParserStore;\n' >>"$TEST_ROOT/case/crates/http-access-runtime/src/lib.rs"
expect_failure root-reexport 'must not be re-exported at the crate root'

make_fixture
sed -i 's/^mod store;$/pub mod store;/' \
    "$TEST_ROOT/case/crates/http-access-runtime/src/http1/mod.rs"
expect_failure public-owner 'store must remain a private implementation module'

make_fixture
sed -i 's/ParserStore,/ParserStore as Http1ParserStore,/' \
    "$TEST_ROOT/case/crates/http-access-runtime/src/http1/mod.rs"
expect_failure facade-alias 'qualified facade must be exactly'

make_fixture
sed -i '/^impl ParserStore {/a\    #[cfg(any(test, feature = "dev-harness"))]\n    pub fn backing_bytes(&self) -> &[u8] { &self.bytes }' \
    "$TEST_ROOT/case/crates/http-access-runtime/src/http1/store.rs"
expect_failure backing-bytes 'development helpers must be exactly'

make_fixture
sed -i 's/^    bytes:/    pub bytes:/' \
    "$TEST_ROOT/case/crates/http-access-runtime/src/http1/store.rs"
expect_failure public-field 'ParserStore fields must remain private'

printf 'P11 C05 HTTP/1 parser API mutation tests passed (5 mutations)\n'
