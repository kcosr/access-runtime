#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/ci-advisory-provisioning-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/ci.yml"
cp "$ROOT/.github/workflows/ci.yml" "$BASELINE"

runner() {
    ACCESS_RUNTIME_CI_WORKFLOW=$1 "$ROOT/scripts/check-ci-advisory-provisioning.py"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'CI advisory provisioning check passed' "$TEST_ROOT/pass.log"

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

missing=$(mutate missing)
sed -i '/      - name: Provision RustSec advisory database/,+4d' "$missing"
expect_failure "$missing" 'missing RustSec provisioning' \
    'expected exactly one RustSec provisioning step; found 0'

offline=$(mutate offline)
sed -i 's/cargo audit --deny warnings/cargo audit --no-fetch --deny warnings/' "$offline"
expect_failure "$offline" 'offline provisioning command' \
    'CI must audit the workspace and both test locks'

no_yanked=$(mutate no-yanked)
sed -i 's/cargo audit --deny warnings/cargo audit --no-yanked --deny warnings/' "$no_yanked"
expect_failure "$no_yanked" 'provisioning command without yanked checks' \
    'CI must audit the workspace and both test locks'

non_denied=$(mutate non-denied)
sed -i 's/cargo audit --deny warnings/cargo audit/' "$non_denied"
expect_failure "$non_denied" 'provisioning command that does not deny warnings' \
    'CI must audit the workspace and both test locks'

for lock in consumer-harness hyper; do
    incomplete=$(mutate "missing-$lock")
    sed -i "/cargo audit .*fixtures.*$lock/d" "$incomplete"
    expect_failure "$incomplete" "missing $lock audit" \
        'CI must audit the workspace and both test locks'
    bypass=$(mutate "bypass-$lock")
    sed -i "/cargo audit .*fixtures.*$lock/s/--no-fetch/--no-fetch --no-yanked/" "$bypass"
    expect_failure "$bypass" "disabled $lock yank check" \
        'CI must audit the workspace and both test locks'
done

duplicate=$(mutate duplicate)
sed -i '/      - name: Gate R/i\      - name: Provision RustSec advisory database\n        run: cargo audit --deny warnings' "$duplicate"
expect_failure "$duplicate" 'duplicate RustSec provisioning' \
    'expected exactly one RustSec provisioning step; found 2'

misordered=$(mutate misordered)
sed -i '/      - name: Provision RustSec advisory database/,+4d' "$misordered"
sed -n '/      - name: Provision RustSec advisory database/,+4p' "$BASELINE" >"$TEST_ROOT/audits"
sed -i "/scripts\/check-repository.sh/r $TEST_ROOT/audits" "$misordered"
expect_failure "$misordered" 'RustSec provisioning after repository checks' \
    'RustSec provisioning must follow the Rust and pinned cargo-audit installs and precede Gate R and repository checks'

channel=$(sed -n 's/^channel = "\([0-9.]*\)"$/\1/p' "$ROOT/rust-toolchain.toml")

floating=$(mutate floating)
sed -i 's/^          rustup toolchain install --profile minimal$/          rustup toolchain install stable --profile minimal/' "$floating"
expect_failure "$floating" 'floating stable toolchain install' \
    'CI must install Rust from rust-toolchain.toml or the pinned API nightly only: rustup toolchain install stable --profile minimal'

old_toolchain=$(mutate old-toolchain)
sed -i '/          rustup toolchain install nightly-2026-07-13 --profile minimal/i\          rustup toolchain install 1.85.0 --profile minimal' "$old_toolchain"
expect_failure "$old_toolchain" 'additional old toolchain install' \
    'CI must install Rust from rust-toolchain.toml or the pinned API nightly only: rustup toolchain install 1.85.0 --profile minimal'

default=$(mutate default)
sed -i '/^          rustup toolchain install --profile minimal$/a\          rustup default stable' "$default"
expect_failure "$default" 'rustup default selection' \
    'CI must not select a rustup default toolchain'

untargeted=$(mutate untargeted)
sed -i "s/rustup target add --toolchain $channel \"/rustup target add \"/" "$untargeted"
expect_failure "$untargeted" 'target installation without the supported toolchain' \
    "CI target installation must use --toolchain $channel"

wrong_target=$(mutate wrong-target)
sed -i "0,/rustup target add --toolchain $channel /s//rustup target add --toolchain stable /" "$wrong_target"
expect_failure "$wrong_target" 'target installation for another toolchain' \
    "CI target installation must use --toolchain $channel"

reordered=$(mutate reordered)
sed -i '/^          rustup toolchain install --profile minimal$/d' "$reordered"
sed -i '/          cargo install cargo-deny --version 0.20.2 --locked/a\          rustup toolchain install --profile minimal' "$reordered"
expect_failure "$reordered" 'Rust install after policy tools' \
    'the Rust install step must first install rust-toolchain.toml with: rustup toolchain install --profile minimal'

printf 'CI advisory provisioning mutation tests passed\n'
