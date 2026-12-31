#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/mitm-dependency-shape-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

make_fixture() {
    local fixture=$1
    rm -rf -- "$fixture"
    mkdir -p \
        "$fixture/scripts" \
        "$fixture/crates/access-flow-relay" \
        "$fixture/crates/access-flow-tls" \
        "$fixture/crates/access-flow-unix" \
        "$fixture/crates/access-processor-conformance" \
        "$fixture/crates/access-tls-trust" \
        "$fixture/crates/http-access-mitm" \
        "$fixture/crates/http-access-runtime" \
        "$fixture/third_party/h2" \
        "$fixture/fixtures/consumer-harness/managed" \
        "$fixture/fixtures/consumer-harness/surface" \
        "$fixture/fixtures/consumer-harness/standalone"
    cp "$SOURCE_ROOT/Cargo.toml" "$SOURCE_ROOT/Cargo.lock" \
        "$SOURCE_ROOT/deny.toml" "$fixture/"
    cp "$SOURCE_ROOT/crates/http-access-mitm/Cargo.toml" \
        "$fixture/crates/http-access-mitm/"
    cp "$SOURCE_ROOT/crates/access-flow-relay/Cargo.toml" \
        "$fixture/crates/access-flow-relay/"
    cp "$SOURCE_ROOT/crates/access-flow-tls/Cargo.toml" \
        "$fixture/crates/access-flow-tls/"
    cp "$SOURCE_ROOT/crates/access-flow-unix/Cargo.toml" \
        "$fixture/crates/access-flow-unix/"
    cp "$SOURCE_ROOT/crates/access-processor-conformance/Cargo.toml" \
        "$fixture/crates/access-processor-conformance/"
    cp "$SOURCE_ROOT/crates/access-tls-trust/Cargo.toml" \
        "$fixture/crates/access-tls-trust/"
    cp "$SOURCE_ROOT/crates/http-access-runtime/Cargo.toml" \
        "$fixture/crates/http-access-runtime/"
    cp "$SOURCE_ROOT/third_party/h2/Cargo.toml" \
        "$fixture/third_party/h2/"
    cp "$SOURCE_ROOT/fixtures/consumer-harness/standalone/Cargo.toml" \
        "$fixture/fixtures/consumer-harness/standalone/"
    cp "$SOURCE_ROOT/fixtures/consumer-harness/managed/Cargo.toml" \
        "$fixture/fixtures/consumer-harness/managed/"
    cp "$SOURCE_ROOT/fixtures/consumer-harness/surface/Cargo.toml" \
        "$fixture/fixtures/consumer-harness/surface/"
    cp "$SOURCE_ROOT/fixtures/consumer-harness/Cargo.lock" \
        "$fixture/fixtures/consumer-harness/"
    cp "$SOURCE_ROOT/scripts/check-mitm-dependency-shape.py" "$fixture/scripts/"
}

expect_failure() {
    local description=$1
    local expected=$2
    local fixture="$TEST_ROOT/case"
    if (cd "$fixture" && scripts/check-mitm-dependency-shape.py) \
        >"$TEST_ROOT/failure.log" 2>&1; then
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

fixture="$TEST_ROOT/case"
make_fixture "$fixture"
(cd "$fixture" && scripts/check-mitm-dependency-shape.py) >/dev/null

make_fixture "$fixture"
sed -i 's/version = "=1.1.6"/version = "=1.0.0"/' "$fixture/Cargo.toml"
expect_failure 'loose rustix version' 'workspace rustix specification must be exactly'

make_fixture "$fixture"
sed -i 's/\["std", "fs", "process"\]/["std", "fs"]/' "$fixture/Cargo.toml"
expect_failure 'missing rustix process feature' 'workspace rustix specification must be exactly'

make_fixture "$fixture"
sed -i "s/target.'cfg(unix)'/target.'cfg(windows)'/" \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'non-Unix rustix placement' \
    "MITM manifest lacks [target.'cfg(unix)'.dependencies]"

make_fixture "$fixture"
sed -i "s/target.'cfg(unix)'/target.'cfg(windows)'/" \
    "$fixture/crates/access-flow-tls/Cargo.toml"
expect_failure 'non-Unix TLS adapter rustix placement' \
    'Access Flow TLS rustix dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i 's/rustix.workspace = true/rustix = "1"/' \
    "$fixture/crates/access-flow-tls/Cargo.toml"
expect_failure 'loose TLS adapter rustix specification' \
    'Access Flow TLS rustix dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i 's/version = "=0.14.0"/version = "=0.13.2"/' "$fixture/Cargo.toml"
expect_failure 'p256 without the crypto-bigint advisory fix' 'workspace p256 specification must be exactly'

make_fixture "$fixture"
sed -i 's/\["ecdsa", "pem", "pkcs8", "std"\]/["ecdsa", "pkcs8", "std"]/' \
    "$fixture/Cargo.toml"
expect_failure 'missing production p256 PEM feature' 'workspace p256 specification must be exactly'

make_fixture "$fixture"
sed -i 's/rustls-pki-types = "=1.15.0"/rustls-pki-types = "1"/' \
    "$fixture/Cargo.toml"
expect_failure 'loose rustls-pki-types version' \
    'workspace rustls-pki-types specification must be exactly'

make_fixture "$fixture"
sed -i '/rustls-pki-types.workspace = true/d' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'missing MITM rustls-pki-types dependency' \
    'MITM rustls-pki-types dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i '/^rustls = /s/version = "=0.23.46"/version = "=0.23.45"/' \
    "$fixture/Cargo.toml"
expect_failure 'inbound rustls without all advisory fixes' \
    'workspace rustls specification must be exactly'

make_fixture "$fixture"
sed -i '/^rustls = /s/features = \["ring", "std", "tls12"\]/features = ["ring", "std"]/' \
    "$fixture/Cargo.toml"
expect_failure 'missing inbound rustls TLS 1.2 feature' \
    'workspace rustls specification must be exactly'

make_fixture "$fixture"
sed -i '/^tokio-rustls = /s/version = "=0.26.4"/version = "=0.26.3"/' \
    "$fixture/Cargo.toml"
expect_failure 'wrong inbound tokio-rustls version' \
    'workspace tokio-rustls specification must be exactly'

make_fixture "$fixture"
sed -i '/^rustls-webpki = /s/features = \["alloc", "ring", "std"\]/features = ["alloc", "std"]/' \
    "$fixture/Cargo.toml"
expect_failure 'nonminimal inbound webpki features' \
    'workspace rustls-webpki specification must be exactly'

make_fixture "$fixture"
sed -i '/^rustls.workspace = true/d' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'missing private inbound rustls placement' \
    'MITM rustls dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i '/^rustls.workspace = true/d' \
    "$fixture/crates/access-tls-trust/Cargo.toml"
expect_failure 'missing shared trust rustls placement' \
    'rustls (rustls) authored placement differs from the exact TLS family boundary'

make_fixture "$fixture"
sed -i '/^rustix.workspace = true/d' \
    "$fixture/crates/access-tls-trust/Cargo.toml"
expect_failure 'missing shared trust rustix placement' \
    'rustix authored placement differs from the exact boundary'

make_fixture "$fixture"
sed -i 's/rustls.workspace = true/rustls = { version = "=0.23.46", default-features = false, features = ["ring", "std", "tls12"] }/' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'direct MITM inbound rustls specification' \
    'MITM rustls dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a rustls-legacy = { package = "rustls", version = "=0.21.12", default-features = false, features = ["tls12"] }' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'legacy inbound rustls alias' \
    'TLS package rustls uses unexpected authored dependency rustls-legacy'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a alternate-legacy-rustls = { package = "rustls", version = "=0.21.12", default-features = false, features = ["tls12"] }' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'alternate inbound rustls alias' \
    'TLS package rustls uses unexpected authored dependency alternate-legacy-rustls'

make_fixture "$fixture"
sed -i '/^rustls-webpki = /s/version = "=0.103.16"/version = "=0.103.14"/' \
    "$fixture/Cargo.toml"
expect_failure 'webpki without all advisory fixes' \
    'workspace rustls-webpki specification must be exactly'

make_fixture "$fixture"
sed -i '/^rustls-webpki = /c\webpki = { package = "rustls-webpki", version = "=0.103.16", default-features = false, features = ["alloc", "ring", "std"] }' \
    "$fixture/Cargo.toml"
expect_failure 'aliased current webpki dependency' \
    'workspace rustls-webpki specification must be exactly'

make_fixture "$fixture"
sed -i '/^rustls-webpki.workspace = true/d' \
    "$fixture/crates/access-flow-tls/Cargo.toml"
expect_failure 'missing Access Flow TLS webpki placement' \
    'Access Flow TLS rustls-webpki must inherit the workspace specification'

make_fixture "$fixture"
sed -i 's/^rustls-webpki.workspace = true$/rustls-webpki = "=0.103.16"/' \
    "$fixture/crates/access-flow-tls/Cargo.toml"
expect_failure 'direct Access Flow TLS webpki specification' \
    'Access Flow TLS rustls-webpki must inherit the workspace specification'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a rustls-webpki.workspace = true' \
    "$fixture/crates/access-flow-unix/Cargo.toml"
expect_failure 'unexpected Access Flow Unix webpki placement' \
    'rustls-webpki (rustls-webpki) authored placement differs'

make_fixture "$fixture"
sed -i 's/version = "=0.3.0"/version = "=0.2.5"/' "$fixture/Cargo.toml"
expect_failure 'X.509 0.2 builder generation' \
    'workspace x509-cert specification must be exactly'

make_fixture "$fixture"
sed -i '/^x509-cert = /d' "$fixture/crates/access-flow-tls/Cargo.toml"
expect_failure 'missing Access Flow TLS x509-cert placement' \
    'Access Flow TLS x509-cert must inherit the workspace specification with exactly hazmat'

make_fixture "$fixture"
sed -i 's/features = \["hazmat"\]/features = ["builder", "hazmat"]/' \
    "$fixture/crates/access-flow-tls/Cargo.toml"
expect_failure 'overfeatured Access Flow TLS x509-cert' \
    'Access Flow TLS x509-cert must inherit the workspace specification with exactly hazmat'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a x509-cert.workspace = true' \
    "$fixture/crates/access-flow-unix/Cargo.toml"
expect_failure 'unexpected Access Flow Unix x509-cert placement' \
    'x509-cert authored placement differs from the exact boundary'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a alternate-x509 = { package = "x509-cert", workspace = true }' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'aliased duplicate x509-cert dependency' \
    'X.509 package x509-cert uses unexpected authored dependency alternate-x509'

make_fixture "$fixture"
sed -i 's/version = "=0.3.0"/version = "0.3.0"/' \
    "$fixture/fixtures/consumer-harness/managed/Cargo.toml"
expect_failure 'loose managed harness x509-cert version' \
    'managed consumer harness x509-cert specification must be exactly'

make_fixture "$fixture"
sed -i '/name = "x509-cert"/{n;s/version = "0.3.0"/version = "0.2.5"/;}' \
    "$fixture/Cargo.lock"
expect_failure 'obsolete resolved x509-cert' \
    'resolved x509-cert version must be exactly 0.3.0'

make_fixture "$fixture"
sed -i 's/p256.workspace = true/p256 = { version = "=0.14.0", default-features = false, features = ["ecdsa", "pem", "pkcs8", "std"] }/' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'direct MITM p256 specification' \
    'MITM p256 dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a second-p256 = { package = "p256", workspace = true }' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'renamed duplicate p256 dependency' 'p256 authored placement differs'

for dependency in fs2 rustls-pemfile rcgen x509-parser time; do
    make_fixture "$fixture"
    sed -i "/^\[dependencies\]/a $dependency = \"1\"" \
        "$fixture/crates/http-access-mitm/Cargo.toml"
    expect_failure "authored forbidden $dependency dependency" \
        "forbidden authored dependency $dependency"
done

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a legacy-pem = { package = "rustls-pemfile", version = "2" }' \
    "$fixture/crates/http-access-mitm/Cargo.toml"
expect_failure 'renamed forbidden dependency' \
    'forbidden authored dependency rustls-pemfile'

make_fixture "$fixture"
sed -i 's/version = "=0.18.2"/version = "=0.12.1"/' "$fixture/Cargo.toml"
expect_failure 'obsolete authored lru 0.12' 'workspace lru specification must be exactly'

make_fixture "$fixture"
sed -i '/name = "lru"/{n;s/version = "0.18.2"/version = "0.12.1"/;}' \
    "$fixture/Cargo.lock"
expect_failure 'obsolete resolved lru 0.12' 'resolved lru version must be exactly 0.18.2'

make_fixture "$fixture"
sed -i '/name = "rustls"/{n;s/version = "0.23.46"/version = "0.21.12"/;}' \
    "$fixture/Cargo.lock"
expect_failure 'obsolete resolved rustls' \
    'resolved rustls versions must be exactly'

make_fixture "$fixture"
sed -i '/name = "rustls"/{n;s/version = "0.23.46"/version = "0.21.12"/;}' \
    "$fixture/fixtures/consumer-harness/Cargo.lock"
expect_failure 'obsolete consumer-harness rustls' \
    'fixtures/consumer-harness/Cargo.lock resolved rustls versions must be exactly'

make_fixture "$fixture"
sed -i '/name = "tokio-rustls"/{n;s/version = "0.26.4"/version = "0.24.1"/;}' \
    "$fixture/fixtures/consumer-harness/Cargo.lock"
expect_failure 'obsolete consumer-harness tokio-rustls' \
    'fixtures/consumer-harness/Cargo.lock resolved tokio-rustls versions must be exactly'

make_fixture "$fixture"
rustsec_marker='RUST''SEC-2026-0098'
sed -i "s/^ignore = \[\]$/ignore = [\"$rustsec_marker\"]/" "$fixture/deny.toml"
expect_failure 'ignored TLS advisory' \
    'deny.toml advisory ignore list must be empty'

make_fixture "$fixture"
sed -i '/^skip = \[/a\    { name = "rustls", version = "0.23.46" },' "$fixture/deny.toml"
expect_failure 'current TLS duplicate exception' \
    'deny.toml must not skip shared TLS package rustls'

make_fixture "$fixture"
sed -i '/^skip = \[/a\    { name = "tokio-rustls", version = "0.24.1" },' "$fixture/deny.toml"
expect_failure 'legacy TLS duplicate exception' \
    'deny.toml must not skip shared TLS package tokio-rustls'

make_fixture "$fixture"
python3 - "$fixture/Cargo.lock" <<'PY'
import pathlib
import sys

lock = pathlib.Path(sys.argv[1])
lock.write_text(
    lock.read_text(encoding="utf-8")
    + '\n[[package]]\nname = "rcgen"\nversion = "0.13.2"\n',
    encoding="utf-8",
)
PY
expect_failure 'forbidden resolved package' 'forbidden resolved package rcgen'

printf 'P11 MITM dependency shape mutation tests passed (46 mutations)\n'
