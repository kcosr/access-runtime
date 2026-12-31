#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/supported-toolchain-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

channel=$(sed -n 's/^channel = "\([0-9.]*\)"$/\1/p' "$SOURCE_ROOT/rust-toolchain.toml")
if [[ ! $channel =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'cannot read the selected toolchain channel\n' >&2
    exit 1
fi
supported=${channel%.*}
fixture="$TEST_ROOT/case"

make_fixture() {
    rm -rf -- "$fixture"
    mkdir -p "$fixture/scripts" "$fixture/third_party/h2"
    cp "$SOURCE_ROOT/rust-toolchain.toml" "$SOURCE_ROOT/clippy.toml" "$fixture/"
    cp "$SOURCE_ROOT/scripts/check-supported-toolchain.py" "$fixture/scripts/"
    cp "$SOURCE_ROOT/third_party/h2/Cargo.toml" "$fixture/third_party/h2/"
    (
        cd "$SOURCE_ROOT"
        find . -name Cargo.toml \
            -not -path './third_party/*' -not -path '*/target/*' -print0
    ) | while IFS= read -r -d '' manifest; do
        mkdir -p "$fixture/$(dirname -- "$manifest")"
        cp "$SOURCE_ROOT/$manifest" "$fixture/$manifest"
    done
}

run_check() {
    (cd "$fixture" && "$@" scripts/check-supported-toolchain.py)
}

expect_failure() {
    local description=$1
    local expected=$2
    shift 2
    if run_check "$@" >"$TEST_ROOT/failure.log" 2>&1; then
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

fake_tool() {
    local tool=$1
    local version=$2
    local directory="$TEST_ROOT/fake-$tool"
    mkdir -p "$directory"
    printf '#!/usr/bin/env bash\nprintf "%s %s (0000000 2026-01-01)\\n"\n' \
        "$tool" "$version" >"$directory/$tool"
    chmod +x "$directory/$tool"
    printf '%s' "$directory"
}

make_fixture
run_check >"$TEST_ROOT/pass.log"
grep -Fq "supported toolchain check passed: Rust $channel; rust-version $supported" \
    "$TEST_ROOT/pass.log"

make_fixture
sed -i 's/^channel = .*/channel = "stable"/' "$fixture/rust-toolchain.toml"
expect_failure 'floating stable channel' \
    'rust-toolchain.toml channel must be an exact stable release'

make_fixture
printf 'targets = ["aarch64-apple-darwin"]\n' >>"$fixture/rust-toolchain.toml"
expect_failure 'toolchain file target list' \
    'rust-toolchain.toml [toolchain] must declare exactly channel and components'

make_fixture
sed -i 's/^components = .*/components = ["rustfmt"]/' "$fixture/rust-toolchain.toml"
expect_failure 'toolchain file without Clippy' \
    "rust-toolchain.toml components must be exactly ['rustfmt', 'clippy']"

make_fixture
fake_rustc=$(fake_tool rustc 1.85.0)
expect_failure 'mismatched active rustc' \
    "active rustc reports 1.85.0; rust-toolchain.toml selects $channel" \
    env PATH="$fake_rustc:$PATH"

make_fixture
fake_cargo=$(fake_tool cargo 1.85.0)
expect_failure 'mismatched active Cargo' \
    "active cargo reports 1.85.0; rust-toolchain.toml selects $channel" \
    env PATH="$fake_cargo:$PATH"

make_fixture
sed -i "s/^rust-version = \"$supported\"$/rust-version = \"1.85.0\"/" "$fixture/Cargo.toml"
expect_failure 'stale workspace rust-version' \
    "Cargo.toml [workspace.package] rust-version must be exactly '$supported'"

make_fixture
sed -i 's/^rust-version.workspace = true$/rust-version = "1.85.0"/' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'stale member rust-version' \
    "crates/http-access-mitm/Cargo.toml package rust-version must be exactly '$supported'"

make_fixture
sed -i '/^rust-version.workspace = true$/d' "$fixture/crates/access-identity/Cargo.toml"
expect_failure 'missing member rust-version' \
    "crates/access-identity/Cargo.toml package rust-version must be exactly '$supported'"

make_fixture
sed -i "s/^rust-version = \"$supported\"$/rust-version = \"1.85.0\"/" \
    "$fixture/fixtures/consumer-harness/managed/Cargo.toml"
expect_failure 'stale consumer harness rust-version' \
    "fixtures/consumer-harness/managed/Cargo.toml package rust-version must be exactly '$supported'"

make_fixture
sed -i "s/^rust-version = \"$supported\"$/rust-version.workspace = true/" \
    "$fixture/fixtures/consumer-harness/surface/Cargo.toml"
expect_failure 'consumer harness inheritance without a workspace value' \
    'fixtures/consumer-harness/surface/Cargo.toml inherits rust-version from a workspace that does not declare'

make_fixture
sed -i 's/^msrv = .*/msrv = "1.85.0"/' "$fixture/clippy.toml"
expect_failure 'stale Clippy MSRV' "clippy.toml msrv must be exactly '$supported'"

make_fixture
sed -i 's/^rust-version = .*/rust-version = "1.0"/' "$fixture/third_party/h2/Cargo.toml"
run_check >/dev/null

printf 'supported toolchain mutation tests passed\n'
