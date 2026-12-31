#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/access-runtime-policy-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

repository="$TEST_ROOT/repository"
mkdir -p "$repository"
(cd "$SOURCE_ROOT" && tar --exclude=.git --exclude=target -cf - .) \
    | (cd "$repository" && tar -xf -)
[[ ! -e $repository/.git && ! -L $repository/.git ]]
cp "$SOURCE_ROOT/Cargo.toml" "$SOURCE_ROOT/Cargo.lock" "$repository/"
mkdir -p "$repository/tools"
cp -R "$SOURCE_ROOT/tools/pipeline-ownership-check" "$repository/tools/"
cp "$SOURCE_ROOT/scripts/gate-r.sh" \
    "$SOURCE_ROOT/scripts/check-dependency-direction.py" \
    "$SOURCE_ROOT/scripts/check-dependency-policy.py" \
    "$SOURCE_ROOT/scripts/check-product-boundaries.py" \
    "$SOURCE_ROOT/scripts/check-private-activation-public-api.py" \
    "$SOURCE_ROOT/scripts/check-public-api.sh" \
    "$SOURCE_ROOT/scripts/check-secrets.py" \
    "$repository/scripts/"

expect_failure() {
    local description=$1
    local expected=$2
    shift 2
    if (cd "$repository" && "$@") >"$TEST_ROOT/failure.log" 2>&1; then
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

mkdir -p "$repository/.git" "$repository/target" \
    "$repository/fixtures/consumer-harness/target" \
    "$repository/third_party/hyper/target"
for excluded in \
    "$repository/.git/excluded.pem" \
    "$repository/target/excluded.pem" \
    "$repository/fixtures/consumer-harness/target/excluded.pem" \
    "$repository/third_party/hyper/target/excluded.pem"; do
    printf '%s%s\n' '-----BEGIN DSA PRIVATE ' 'KEY-----' >"$excluded"
done
if ! (cd "$repository" && scripts/check-secrets.py) \
    >"$TEST_ROOT/excluded-secret-scan.log" 2>&1; then
    printf 'excluded Git or target material affected the source secret scan\n' >&2
    cat "$TEST_ROOT/excluded-secret-scan.log" >&2
    exit 1
fi
rm -rf -- "$repository/.git" "$repository/target" \
    "$repository/fixtures/consumer-harness/target" \
    "$repository/third_party/hyper/target"

regular_target="$repository/crates/http-access-types/target"
printf '%s%s\n' '-----BEGIN DSA PRIVATE ' 'KEY-----' >"$regular_target"
expect_failure 'regular secret-bearing file named target' 'possible secret:' \
    scripts/check-secrets.py
rm "$regular_target"

nested_target="$repository/crates/http-access-types/target"
mkdir "$nested_target"
printf '%s%s\n' '-----BEGIN DSA PRIVATE ' 'KEY-----' >"$nested_target/exposed"
expect_failure 'nested crate target secret material' 'possible secret:' \
    scripts/check-secrets.py
rm -rf -- "$nested_target"

ln -s "$TEST_ROOT" "$repository/crates/http-access-types/exposed.pem"
expect_failure 'secret-bearing directory symlink name' 'secret-bearing file type is forbidden:' \
    scripts/check-secrets.py
rm "$repository/crates/http-access-types/exposed.pem"

cp "$repository/Cargo.lock" "$TEST_ROOT/Cargo.lock"
printf 'version = 4\n' >"$repository/Cargo.lock"
expect_failure 'stale Cargo.lock' 'lock file' \
    scripts/gate-r.sh
cp "$TEST_ROOT/Cargo.lock" "$repository/Cargo.lock"

# The independent test lockfiles are outside the root cargo metadata graph.
for lock in fixtures/consumer-harness/Cargo.lock scripts/tests/fixtures/hyper/Cargo.lock; do
    printf 'invalid lock\n' >"$repository/$lock"
    expect_failure "unreadable test lock $lock" "Couldn't load $lock" \
        scripts/check-dependency-policy.py
    cp "$SOURCE_ROOT/$lock" "$repository/$lock"
done

library="$repository/crates/http-access-types/src/lib.rs"
cp "$library" "$TEST_ROOT/lib.rs"
cat >>"$library" <<'EOF'

macro_rules! exported_type {
    ($visibility:vis $name:ident) => {
        #[doc = "A generated public type."]
        $visibility struct $name;
    };
}
exported_type!(pub MacroGenerated);
EOF
expect_failure 'macro-generated public API change' \
    'public API differs from public-api.txt' scripts/check-public-api.sh
cp "$TEST_ROOT/lib.rs" "$library"

binary="$repository/crates/http-access-types/binary.dat"
printf '\0%s%s\n' '-----BEGIN DSA PRIVATE ' 'KEY-----' >"$binary"
expect_failure 'untracked NUL-containing DSA private key material' 'possible secret:' \
    scripts/check-secrets.py
rm "$binary"

mkdir -p "$repository/crates/http-access-types/tests"
printf '%s\n' 'const PRODUCT_NAME: &str = "acl_proxy";' \
    >"$repository/crates/http-access-types/tests/product.rs"
expect_failure 'product token outside src' 'product boundary violation:' \
    scripts/check-product-boundaries.py
rm -rf "$repository/crates/http-access-types/tests"

mkdir -p "$repository/fixtures/consumer-harness/standalone/tests"
printf '%s\n' 'const PRODUCT_NAME: &str = "acl_proxy";' \
    >"$repository/fixtures/consumer-harness/standalone/tests/product.rs"
expect_failure 'product token in consumer harness fixture' \
    'product boundary violation:' scripts/check-product-boundaries.py
rm "$repository/fixtures/consumer-harness/standalone/tests/product.rs"

consumer="$repository/fixtures/consumer-harness/surface/Cargo.toml"
cp "$consumer" "$TEST_ROOT/consumer-Cargo.toml"
sed -i \
    '/^credential-core = /{s/^credential-core = {/renamed-credential = { package = "credential-core",/; s/version = "=/version = "/;}' \
    "$consumer"
expect_failure 'renamed loose shared dependency version' \
    'shared dependency requires relative path plus version' \
    scripts/check-dependency-policy.py
cp "$TEST_ROOT/consumer-Cargo.toml" "$consumer"

mkdir -p "$repository/third_party/local-extra/src"
cat >"$repository/third_party/local-extra/Cargo.toml" <<'EOF'
[package]
name = "local-extra"
version = "0.1.0"
edition = "2024"
EOF
printf 'pub struct LocalExtra;\n' >"$repository/third_party/local-extra/src/lib.rs"
sed -i 's#"third_party/hyper"\]#"third_party/hyper", "third_party/local-extra"]#' \
    "$repository/Cargo.toml"
cp "$repository/crates/http-access-types/Cargo.toml" \
    "$TEST_ROOT/http-access-types-Cargo.toml"
printf '\nlocal-extra = { path = "../../third_party/local-extra" }\n' >> \
    "$repository/crates/http-access-types/Cargo.toml"
(cd "$repository" && cargo metadata --format-version 1 >/dev/null)
expect_failure 'unreviewed repository path package' \
    'external dependency has forbidden source: local-extra' \
    scripts/check-dependency-policy.py
rm -rf "$repository/third_party/local-extra"
cp "$SOURCE_ROOT/Cargo.toml" "$repository/Cargo.toml"
cp "$TEST_ROOT/http-access-types-Cargo.toml" \
    "$repository/crates/http-access-types/Cargo.toml"
cp "$TEST_ROOT/Cargo.lock" "$repository/Cargo.lock"

manifest="$repository/crates/credential-core/Cargo.toml"
cp "$manifest" "$TEST_ROOT/credential-core-Cargo.toml"
sed -i '/http-access-types.workspace = true/a http-access-redaction.workspace = true' \
    "$manifest"
(cd "$repository" && cargo metadata --format-version 1 >/dev/null)
expect_failure 'forbidden internal dependency direction' \
    'has forbidden internal dependencies' scripts/check-dependency-direction.py
cp "$TEST_ROOT/credential-core-Cargo.toml" "$manifest"
cp "$TEST_ROOT/Cargo.lock" "$repository/Cargo.lock"

types_manifest="$repository/crates/http-access-types/Cargo.toml"
cat >>"$types_manifest" <<'EOF'

[features]
patch = []
EOF
if ! (cd "$repository" && scripts/check-dependency-policy.py) \
    >"$TEST_ROOT/nested-patch.log" 2>&1; then
    printf 'nested non-override patch key was rejected\n' >&2
    cat "$TEST_ROOT/nested-patch.log" >&2
    exit 1
fi

root_manifest="$repository/Cargo.toml"
sed -i '/hyper = { path = "third_party\/hyper" }/a http-access-types = { path = "crates/http-access-types" }' \
    "$root_manifest"
expect_failure 'dependency source override' 'dependency source overrides must be exactly' \
    scripts/check-dependency-policy.py

printf 'repository policy mutation tests passed\n'
