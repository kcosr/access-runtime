#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/upgrade-dependency-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT INT TERM

make_fixture() {
    local fixture=$1
    rm -rf -- "$fixture"
    mkdir -p "$fixture/scripts" "$fixture/crates/http-access-runtime/src/upgrade_relay" \
        "$fixture/fixtures/consumer-harness" \
        "$fixture/third_party/hyper"
    cp "$SOURCE_ROOT/Cargo.toml" "$SOURCE_ROOT/Cargo.lock" "$fixture/"
    cp "$SOURCE_ROOT/crates/http-access-runtime/Cargo.toml" "$fixture/crates/http-access-runtime/"
    cp "$SOURCE_ROOT/third_party/hyper/Cargo.toml" "$fixture/third_party/hyper/"
    cp "$SOURCE_ROOT/crates/http-access-runtime/src/upgrade_runtime.rs" \
        "$SOURCE_ROOT/crates/http-access-runtime/src/upgrade_relay.rs" \
        "$fixture/crates/http-access-runtime/src/"
    cp "$SOURCE_ROOT/crates/http-access-runtime/src/upgrade_relay/capacity.rs" "$fixture/crates/http-access-runtime/src/upgrade_relay/"
    cp "$SOURCE_ROOT/fixtures/consumer-harness/Cargo.lock" "$fixture/fixtures/consumer-harness/"
    cp "$SOURCE_ROOT/fixtures/consumer-harness/Cargo.toml" "$fixture/fixtures/consumer-harness/"
    cp "$SOURCE_ROOT/scripts/check-upgrade-dependency-shape.py" "$fixture/scripts/"
    for lockfile in "$fixture/fixtures/consumer-harness/Cargo.lock"; do
        grep -Fq 'name = "flate2"' "$lockfile" || \
            printf '\n[[package]]\nname = "flate2"\nversion = "1.1.9"\n' >>"$lockfile"
        grep -Fq 'name = "miniz_oxide"' "$lockfile" || \
            printf '\n[[package]]\nname = "miniz_oxide"\nversion = "0.8.9"\n' >>"$lockfile"
    done
}

runner() {
    UPGRADE_DEPENDENCY_ROOT=$1 "$1/scripts/check-upgrade-dependency-shape.py"
}

expect_failure() {
    local description=$1 expected=$2 fixture="$TEST_ROOT/case"
    if runner "$fixture" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    grep -Fq -- "$expected" "$TEST_ROOT/failure.log" || {
        printf '%s failed for the wrong reason; expected: %s\n' "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    }
}

fixture="$TEST_ROOT/case"
make_fixture "$fixture"
runner "$fixture" >/dev/null

make_fixture "$fixture"
sed -i '/^\[patch.crates-io\]/,+1d' "$fixture/Cargo.toml"
expect_failure 'missing root Hyper redirect' 'root crates.io patch must be exactly'

make_fixture "$fixture"
sed -i 's/version = "=1.10.1"/version = "1"/' "$fixture/Cargo.toml"
expect_failure 'loose registry Hyper workspace declaration' \
    'workspace Hyper specification must be the exact local client/server union'

make_fixture "$fixture"
sed -i '/^\[patch.crates-io\]/,+1d' "$fixture/fixtures/consumer-harness/Cargo.toml"
expect_failure 'missing consumer Hyper redirect' 'consumer crates.io patch must be exactly'

make_fixture "$fixture"
sed -i 's/, "server"//' "$fixture/Cargo.toml"
expect_failure 'missing Hyper server feature' \
    'workspace Hyper specification must be the exact local client/server union'

make_fixture "$fixture"
sed -i '0,/hyper.workspace = true/s//hyper = { workspace = true, features = ["full"] }/' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'crate-local full Hyper feature' \
    'runtime Hyper dependency must inherit the workspace specification'

make_fixture "$fixture"
sed -i '/name = "hyper"/{n;a source = "registry+https://github.com/rust-lang/crates.io-index"
}' "$fixture/Cargo.lock"
expect_failure 'registry-resolved Hyper' \
    'Cargo.lock Hyper must be the repository-owned path package'

make_fixture "$fixture"
sed -i 's/version = "=1.1.9"/version = "1"/' "$fixture/Cargo.toml"
expect_failure 'loose flate2 version' 'workspace flate2 specification must be exactly'

make_fixture "$fixture"
sed -i 's/features = \["rust_backend"\]/features = ["zlib"]/' "$fixture/Cargo.toml"
expect_failure 'native flate2 backend' 'workspace flate2 specification must be exactly'

make_fixture "$fixture"
sed -i '/^flate2.workspace = true/d' "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'missing runtime flate2' 'runtime flate2 dependency must inherit'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a deflate-engine = { package = "flate2", workspace = true }' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'aliased duplicate flate2' \
    'shared dependency flate2 uses unexpected authored alias deflate-engine'

make_fixture "$fixture"
sed -i 's/rand = "=0.10.3"/rand = "=0.8.6"/' "$fixture/Cargo.toml"
expect_failure 'alternate Rand family' 'workspace rand specification must be exactly'

make_fixture "$fixture"
sed -i 's/zeroize = "=1.9.0"/zeroize = "1"/' "$fixture/Cargo.toml"
expect_failure 'loose Zeroize family' 'workspace zeroize specification must be exactly'

for dependency in chrono tungstenite websocket; do
    make_fixture "$fixture"
    sed -i "/^\[dependencies\]/a $dependency = \"1\"" \
        "$fixture/crates/http-access-runtime/Cargo.toml"
    expect_failure "forbidden authored $dependency" "forbidden dependency $dependency"
done

make_fixture "$fixture"
sed -i 's/allocator-api2 = "=0.2.21"/allocator-api2 = "0.2"/' "$fixture/Cargo.toml"
expect_failure 'loose allocator-api2 version' \
    'workspace allocator-api2 specification must be exactly'

make_fixture "$fixture"
sed -i 's/httparse = "=1.10.1"/httparse = "1"/' "$fixture/Cargo.toml"
expect_failure 'loose httparse version' \
    'workspace httparse specification must be exactly'

make_fixture "$fixture"
sed -i '/^allocator-api2.workspace = true/d' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'missing runtime allocator-api2' \
    'runtime allocator-api2 dependency must inherit'

make_fixture "$fixture"
sed -i '/^httparse.workspace = true/d' "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'missing runtime httparse' 'runtime httparse dependency must inherit'

make_fixture "$fixture"
sed -i '/^\[dependencies\]/a ws-engine = { package = "tokio-tungstenite", version = "1" }' \
    "$fixture/crates/http-access-runtime/Cargo.toml"
expect_failure 'aliased WebSocket engine' 'forbidden dependency tokio-tungstenite authored as ws-engine'

make_fixture "$fixture"
sed -i '/name = "flate2"/{n;s/version = "1.1.9"/version = "1.1.8"/;}' "$fixture/Cargo.lock"
expect_failure 'wrong resolved flate2' 'Cargo.lock resolved flate2 versions must be exactly'

make_fixture "$fixture"
sed -i '/name = "miniz_oxide"/{n;s/version = "0.8.9"/version = "0.8.8"/;}' "$fixture/Cargo.lock"
expect_failure 'wrong resolved miniz_oxide' 'Cargo.lock resolved miniz_oxide versions must be exactly'

make_fixture "$fixture"
sed -i 's/WEBSOCKET_INFLATE_STATE_BYTES: usize = 43_296/WEBSOCKET_INFLATE_STATE_BYTES: usize = 65_536/' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'arbitrary decoder authority' 'pinned miniz_oxide InflateState payload authority'

make_fixture "$fixture"
sed -i '/let codec_count = projection.codec_workspace/i\    let _ = Compress::new();' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'production compressor path' 'production relay must not retain compressor API Compress::new'

make_fixture "$fixture"
sed -i '/pool: Arc<WireBufferPool>,/d' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'decoder without retained charge' \
    'charged decoder wrapper must retain the pool until decoder return'

make_fixture "$fixture"
sed -i '/decoders: \[Option<Decompress>; 3\],/d' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'precommit authority without decoder ownership' \
    'precommit codec authority must structurally own the allocated decoder'

make_fixture "$fixture"
sed -i '/pub(crate) fn into_decoders(self) -> \[Option<Decompress>; 3\]/d' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'missing consuming decoder transfer' \
    'precommit codec authority must expose one consuming decoder transfer'

make_fixture "$fixture"
sed -i '/^            decoders,$/d' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'reservation drops preallocated decoder' \
    'upgrade reservation must transfer the preallocated decoder into its codec authority'

make_fixture "$fixture"
sed -i 's/(index < codec_count).then(|| Decompress::new(false))/Some(Decompress::new(false))/' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'unconditional precommit decoder allocation' \
    'decoder construction must be conditional on admitted fixed codec workspace'

make_fixture "$fixture"
sed -i 's/let mut decoder = wire.charged_decompress()?/let mut decoder = Decompress::new(false)/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'raw decoder bypass' \
    'post-101 relay must not construct a decoder'

make_fixture "$fixture"
sed -i 's/let \[codec, client_capacity_codec, server_capacity_codec\] = parts.codec.into_decoders();/let codec = None;/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'relay bypasses decoder authority transfer' \
    'relay arena must consume exactly one preallocated decoder authority'

make_fixture "$fixture"
sed -i 's/codec: Mutex::new(codec),/codec: Mutex::new(None),/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'relay pool discards decoder' \
    'relay pool must retain the preallocated decoder behind exclusive ownership'

make_fixture "$fixture"
sed -i '/let mut decoder = wire.charged_decompress()?/a\    drop(decoder);' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'early decoder drop' \
    'decoder or codec pool must not be explicitly dropped before structural return'

make_fixture "$fixture"
sed -i 's/self.charge_codec()/Err(RelayProtocolError::Allocation)/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'missing decoder charge' \
    'charged decoder constructor must acquire the preallocated codec exactly once'

make_fixture "$fixture"
sed -i '/decoder.reset(false);/d' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'decoder reused without reset' \
    'charged decoder must reset before reuse'

make_fixture "$fixture"
sed -i 's/= Some(decoder);/= None;/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'decoder not returned to pool' \
    'charged decoder must return exclusive ownership to the pool'

make_fixture "$fixture"
printf '\n[[package]]\nname = "chrono"\nversion = "0.4.41"\n' \
    >>"$fixture/fixtures/consumer-harness/Cargo.lock"
expect_failure 'forbidden resolved Chrono' \
    'fixtures/consumer-harness/Cargo.lock resolves forbidden package chrono'

for module in upgrade_relay upgrade_relay/capacity; do
    make_fixture "$fixture"
    # Inject after the final test module as well: production guards must scan
    # the complete include, not stop at its first cfg(test) block.
    printf '\nfn unaccounted_codec() { let _ = Decompress::new(false); }\n' \
        >>"$fixture/crates/http-access-runtime/src/$module.rs"
    expect_failure "post-101 codec in $module" 'post-101 relay must not construct a decoder'
done

make_fixture "$fixture"
sed -i 's/{ 3 } else { 1 }/{ 1 } else { 1 }/g' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'unfunded directional codecs' \
    'active processing must fund three codecs while other compression funds one'

make_fixture "$fixture"
sed -i 's/projection.codec_workspace \/ WEBSOCKET_INFLATE_STATE_BYTES/3/' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'unconditionally allocated directional codecs' \
    'codec slots must be derived from admitted workspace'

make_fixture "$fixture"
sed -i 's/Mutex::new(server_capacity_codec)/Mutex::new(None)/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'server slot drops transferred codec' \
    'server capacity codec must retain transferred authority'

make_fixture "$fixture"
sed -i 's/capacity_direction: Some(direction)/capacity_direction: None/' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'directional codec returned to ordinary slot' \
    'capacity acquisition must retain its return direction'

make_fixture "$fixture"
sed -i 's/Some(wire.capacity_decompress(direction)?)/None/g' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay/capacity.rs"
expect_failure 'capacity validation bypasses codec authority' \
    'both capacity validators must borrow admitted directional codecs'

make_fixture "$fixture"
sed -i 's/Zeroizing::new(\[0_u8; 8192\])/Zeroizing::new([0_u8; 16384])/g' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay/capacity.rs"
expect_failure 'capacity workspace silently grows' \
    'capacity relay and validator must retain fixed 8 KiB payload workspace'

printf 'P11 C05 upgrade dependency shape mutation tests passed\n'
