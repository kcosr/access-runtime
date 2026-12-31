#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/supported-target-selection.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BIN="$TEST_ROOT/bin"
mkdir -p "$BIN"

cat >"$BIN/rustc" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == -vV ]]; then
    printf 'rustc test\nhost: %s\n' "$TEST_HOST"
    exit 0
fi
exit 1
EOF

cat >"$BIN/rustup" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == target && ${2:-} == list && ${3:-} == --installed ]]; then
    printf '%s\n' \
        x86_64-unknown-linux-gnu \
        aarch64-unknown-linux-gnu \
        aarch64-apple-darwin \
        x86_64-pc-windows-msvc
    exit 0
fi
exit 1
EOF

cat >"$BIN/cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TEST_CARGO_LOG"
EOF
chmod +x "$BIN/rustc" "$BIN/rustup" "$BIN/cargo"
for tool in bash dirname env grep sed; do
    ln -s "$(command -v "$tool")" "$BIN/$tool"
done

run_check() {
    local host=$1
    local targets=$2
    : >"$TEST_ROOT/cargo.log"
    PATH="$BIN" \
        TEST_HOST="$host" \
        TEST_CARGO_LOG="$TEST_ROOT/cargo.log" \
        ACCESS_RUNTIME_COMPILE_TARGETS="$targets" \
        "$ROOT/scripts/check-supported-targets.sh"
}

expect_failure() {
    local host=$1
    local targets=$2
    local message=$3
    if run_check "$host" "$targets" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$message" >&2
        exit 1
    fi
}

expect_failure \
    x86_64-unknown-linux-gnu \
    aarch64-apple-darwin \
    'Apple target on Linux'
grep -Fq 'is not supported on host' "$TEST_ROOT/failure.log"
[[ ! -s $TEST_ROOT/cargo.log ]]

expect_failure \
    x86_64-pc-windows-msvc \
    aarch64-unknown-linux-gnu \
    'Linux target on Windows'
grep -Fq 'is not supported on host' "$TEST_ROOT/failure.log"
[[ ! -s $TEST_ROOT/cargo.log ]]

expect_failure \
    x86_64-unknown-linux-gnu \
    'x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu' \
    'Linux arm64 assignment without its C compiler'
grep -Fq 'required C compiler is not installed' "$TEST_ROOT/failure.log"

cat >"$BIN/aarch64-linux-gnu-gcc" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$BIN/aarch64-linux-gnu-gcc"

run_check \
    x86_64-unknown-linux-gnu \
    'x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu' \
    >"$TEST_ROOT/linux.log"
grep -Fqx -- 'check --workspace --all-targets --all-features --locked --target x86_64-unknown-linux-gnu' "$TEST_ROOT/cargo.log"
grep -Fqx -- 'check --workspace --all-targets --all-features --locked --target aarch64-unknown-linux-gnu' "$TEST_ROOT/cargo.log"
grep -Fqx -- 'check --manifest-path fixtures/consumer-harness/Cargo.toml --locked -p access-runtime-consumer-surface --target x86_64-unknown-linux-gnu' "$TEST_ROOT/cargo.log"
grep -Fqx -- 'check --manifest-path fixtures/consumer-harness/Cargo.toml --locked -p access-runtime-consumer-surface --target aarch64-unknown-linux-gnu' "$TEST_ROOT/cargo.log"
[[ $(wc -l <"$TEST_ROOT/cargo.log") -eq 4 ]]

run_check aarch64-apple-darwin aarch64-apple-darwin >"$TEST_ROOT/apple.log"
grep -Fqx -- 'check --workspace --all-targets --all-features --locked --target aarch64-apple-darwin' "$TEST_ROOT/cargo.log"
grep -Fqx -- 'check --manifest-path fixtures/consumer-harness/Cargo.toml --locked -p access-runtime-consumer-surface --target aarch64-apple-darwin' "$TEST_ROOT/cargo.log"
[[ $(wc -l <"$TEST_ROOT/cargo.log") -eq 2 ]]

run_check x86_64-pc-windows-msvc x86_64-pc-windows-msvc >"$TEST_ROOT/windows.log"
grep -Fqx -- 'check --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc' "$TEST_ROOT/cargo.log"
grep -Fqx -- 'check --manifest-path fixtures/consumer-harness/Cargo.toml --locked -p access-runtime-consumer-surface --target x86_64-pc-windows-msvc' "$TEST_ROOT/cargo.log"
[[ $(wc -l <"$TEST_ROOT/cargo.log") -eq 2 ]]

grep -Fqx \
    '          ACCESS_RUNTIME_COMPILE_TARGETS: x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu' \
    "$ROOT/.github/workflows/ci.yml"
grep -Fqx '          - runner: macos-15' "$ROOT/.github/workflows/ci.yml"
grep -Fqx '            target: aarch64-apple-darwin' "$ROOT/.github/workflows/ci.yml"
grep -Fqx '          - runner: windows-latest' "$ROOT/.github/workflows/ci.yml"
grep -Fqx '            target: x86_64-pc-windows-msvc' "$ROOT/.github/workflows/ci.yml"
if grep -Fq 'runner: macos-14' "$ROOT/.github/workflows/ci.yml"; then
    printf 'deprecated macOS 14 runner remains assigned\n' >&2
    exit 1
fi

printf 'supported-target host selection tests passed\n'
