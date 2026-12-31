#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/header-ownership-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

cargo test --quiet --locked -p pipeline-ownership-check

BASE="$TEST_ROOT/baseline"
mkdir -p "$BASE/crates/http-access-runtime/src"
cat >"$BASE/crates/http-access-runtime/src/lib.rs" <<'EOF'
mod header_hygiene;
mod private_transport;
EOF
cat >"$BASE/crates/http-access-runtime/src/private_transport.rs" <<'EOF'
use http::HeaderName;

pub struct PrivateTransport;
pub fn private_header(_: HeaderName) {}
EOF
cat >"$BASE/crates/http-access-runtime/src/header_hygiene.rs" <<'EOF'
use std::fmt;
use http_access_types::HeaderName;

pub enum HeaderHygieneError { Invalid }
pub struct SanitizedRequestHead;
pub struct SanitizedConnectRequestHead;
pub enum PreparedRequestTargetForm { Origin }
pub struct PreparedRequestTarget;
pub struct PreparedRequestHead;

pub fn sanitize_request_head() {}
pub fn sanitize_connect_request_head() {}
pub fn prepare_request_head() {}
pub fn prepare_upgrade_request_head() {}
pub fn sanitize_response_headers() {}
pub fn prepare_upgrade_response_headers() {}
pub fn validate_header_projection() {}
pub fn prepartition_connection_nominations() {}
pub fn is_prepartition_caller_credential_header() {}
pub fn neutral_header(_: HeaderName) {}
EOF

runner() {
    cargo run --quiet --locked -p pipeline-ownership-check -- header-shared "$1"
}

runner "$BASE" >"$TEST_ROOT/pass.log"
grep -Fq 'shared header hygiene ownership gate passed' "$TEST_ROOT/pass.log"

expect_failure() {
    local root=$1
    local description=$2
    local expected=$3
    if runner "$root" >"$TEST_ROOT/failure.log" 2>&1; then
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

case_root="$TEST_ROOT/direct-transport"
cp -R "$BASE" "$case_root"
printf '\nuse hyper::Body; fn escaped(_: Body) {}\n' \
    >>"$case_root/crates/http-access-runtime/src/header_hygiene.rs"
expect_failure "$case_root" 'direct shared transport import' \
    'shared header hygiene boundary violations:'

case_root="$TEST_ROOT/transport-alias"
cp -R "$BASE" "$case_root"
printf '\nuse hyper as transport;\n' \
    >>"$case_root/crates/http-access-runtime/src/lib.rs"
printf '\nuse crate::transport::Body; fn escaped(_: Body) {}\n' \
    >>"$case_root/crates/http-access-runtime/src/header_hygiene.rs"
expect_failure "$case_root" 'crate-local shared transport alias' \
    'shared header hygiene must not depend on crate-local modules'

case_root="$TEST_ROOT/unknown-macro"
cp -R "$BASE" "$case_root"
printf '\ntransport_path!(transport);\n' \
    >>"$case_root/crates/http-access-runtime/src/header_hygiene.rs"
expect_failure "$case_root" 'parameterized shared transport macro' \
    'shared header hygiene invokes a non-audited macro: transport_path'

case_root="$TEST_ROOT/cfg-disabled"
cp -R "$BASE" "$case_root"
printf '\n#[cfg(any())] fn inactive(_: hyper::Body) {}\n' \
    >>"$case_root/crates/http-access-runtime/src/header_hygiene.rs"
runner "$case_root" >"$TEST_ROOT/cfg-pass.log"
grep -Fq 'shared header hygiene ownership gate passed' "$TEST_ROOT/cfg-pass.log"

printf 'runtime-local shared header checker tests passed (3 mutations, 1 cfg exclusion, 1 file-scoped alias regression)\n'
