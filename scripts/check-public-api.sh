#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

tool_version='cargo-public-api 0.52.0'
toolchain='nightly-2026-07-13'
if ! command -v cargo-public-api >/dev/null 2>&1; then
    printf 'cargo-public-api 0.52.0 is required\n' >&2
    exit 1
fi
if [[ $(cargo public-api --version) != "$tool_version" ]]; then
    printf 'expected %s\n' "$tool_version" >&2
    exit 1
fi
rustup run "$toolchain" rustc --version >/dev/null

packages=(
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
    credential-core
    http-access-conformance
    http-access-mitm
    http-access-policy-acl
    http-access-redaction
    http-access-runtime
    http-access-types
    http-access-url
)
generated=$(mktemp "${TMPDIR:-/tmp}/access-runtime-public-api.XXXXXX")
rustdoc_target=$(mktemp -d "${TMPDIR:-/tmp}/access-runtime-rustdoc.XXXXXX")
cleanup() {
    rm -f -- "$generated"
    rm -rf -- "$rustdoc_target"
}
trap cleanup EXIT INT TERM

env -u RUSTDOCFLAGS \
    CARGO_TARGET_DIR="$rustdoc_target" \
    RUSTUP_TOOLCHAIN="$toolchain" \
    cargo rustdoc --locked --package access-flow-tls --all-features \
    --target x86_64-unknown-linux-gnu -- \
    -Z unstable-options --output-format json --document-hidden-items \
    >/dev/null 2>&1
rustdoc_json="$rustdoc_target/x86_64-unknown-linux-gnu/doc/access_flow_tls.json"
env -u RUSTDOCFLAGS \
    CARGO_TARGET_DIR="$rustdoc_target" \
    RUSTUP_TOOLCHAIN="$toolchain" \
    cargo rustdoc --locked --package access-tls-trust --all-features \
    --target x86_64-unknown-linux-gnu -- \
    -Z unstable-options --output-format json --document-hidden-items \
    >/dev/null 2>&1
trust_rustdoc_json="$rustdoc_target/x86_64-unknown-linux-gnu/doc/access_tls_trust.json"

lock_before=$(sha256sum Cargo.lock)
first=true
for package in "${packages[@]}"; do
    if [[ $first == true ]]; then
        first=false
    else
        printf '\n' >>"$generated"
    fi
    printf '[%s]\n' "$package" >>"$generated"
    env -u RUSTDOCFLAGS \
        CARGO_TARGET_DIR="$rustdoc_target" \
        RUSTUP_TOOLCHAIN="$toolchain" \
        cargo public-api \
        --package "$package" --all-features --color never \
        --target x86_64-unknown-linux-gnu 2>/dev/null >>"$generated"
done
lock_after=$(sha256sum Cargo.lock)
if [[ "$lock_before" != "$lock_after" ]]; then
    printf 'public API generation modified Cargo.lock\n' >&2
    exit 1
fi

scripts/check-private-activation-public-api.py \
    "$generated" public-api.txt "$rustdoc_json" "$trust_rustdoc_json"

if ! diff -u public-api.txt "$generated"; then
    printf 'public API differs from public-api.txt (Linux x86_64 baseline); review semver impact and update intentionally\n' >&2
    exit 1
fi

printf 'semantic public API and semver baseline check passed (Linux x86_64)\n'
