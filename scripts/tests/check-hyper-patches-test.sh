#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/hyper-patch-gate-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT INT TERM

BASELINE="$TEST_ROOT/baseline"
mkdir -p "$BASELINE/scripts" "$BASELINE/crates/http-access-runtime/src" \
    "$BASELINE/fixtures/consumer-harness" "$BASELINE/third_party/h2" \
    "$BASELINE/third_party/hyper"
cp "$SOURCE_ROOT/scripts/check-hyper-patches.sh" "$BASELINE/scripts/"
cp "$SOURCE_ROOT/Cargo.toml" "$SOURCE_ROOT/Cargo.lock" "$BASELINE/"
cp "$SOURCE_ROOT/PROVENANCE.md" "$SOURCE_ROOT/THIRD_PARTY_NOTICES" "$BASELINE/"
cp "$SOURCE_ROOT/crates/http-access-runtime/Cargo.toml" \
    "$BASELINE/crates/http-access-runtime/"
cp "$SOURCE_ROOT/crates/http-access-runtime/src/downstream_publication.rs" \
    "$BASELINE/crates/http-access-runtime/src/"
cp "$SOURCE_ROOT/fixtures/consumer-harness/Cargo.toml" \
    "$SOURCE_ROOT/fixtures/consumer-harness/Cargo.lock" \
    "$BASELINE/fixtures/consumer-harness/"
tar --exclude='./target' -C "$SOURCE_ROOT/third_party/hyper" -cf - . \
    | tar -C "$BASELINE/third_party/hyper" -xf -
tar --exclude='./target' -C "$SOURCE_ROOT/third_party/h2" -cf - . \
    | tar -C "$BASELINE/third_party/h2" -xf -

run_gate() { "$1/scripts/check-hyper-patches.sh"; }
run_gate "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'Hyper 1.10.1 local patch ownership gate passed' "$TEST_ROOT/pass.log"

expect_failure() {
    local root=$1
    local description=$2
    if run_gate "$root" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    grep -Fq 'Hyper 1.10.1 patch ownership violation:' "$TEST_ROOT/failure.log"
}

check_hyper_behavior() (
    local root=$1 test_name=$2 manifest="$1/third_party/hyper/Cargo.toml"
    local log="$TEST_ROOT/behavior.log"
    export CARGO_TARGET_DIR="$TEST_ROOT/hyper-target"

    # The archived crate files are provenance inputs. Use the reviewed test
    # graph and the matching h2 fork only in this disposable copy.
    sed -i '/^\[dev-dependencies\.pretty_env_logger\]$/,+1d' "$manifest"
    cat >>"$manifest" <<'EOF'

[dev-dependencies.pretty_env_logger]
package = "env_logger"
version = "0.11"
default-features = false

[patch.crates-io]
h2 = { path = "../h2" }
EOF
    cp "$SOURCE_ROOT/scripts/tests/fixtures/hyper/Cargo.lock" "$root/third_party/hyper/"

    # Allow the positive control to fetch locked dependencies on a cold runner.
    local -a test_cmd=(cargo test --locked --manifest-path "$manifest" --lib --features full)
    if ! "${test_cmd[@]}" -- --color never --format pretty >"$log" 2>&1 ||
        ! grep -Fxq "test $test_name ... ok" "$log"; then
        cat "$log" >&2
        printf 'Hyper positive control failed or did not run\n' >&2
        exit 1
    fi

    # Force a rebuild even on filesystems with coarse modification times.
    cargo clean --locked --offline --manifest-path "$manifest" -p hyper
    sed -i '0,/me.body_tx.reserve_capacity(0);/s//\/\/ capacity probe retained/' \
        "$root/third_party/hyper/src/proto/h2/mod.rs"
    if "${test_cmd[@]}" --offline "$test_name" -- --exact --color never --format pretty >"$log" 2>&1 ||
        ! grep -Fxq "test $test_name ... FAILED" "$log" ||
        ! grep -Fq "the declared-complete stream retained the sibling's connection capacity" "$log"; then
        cat "$log" >&2
        printf 'Expected the retained EOF probe to block the sibling stream\n' >&2
        exit 1
    fi
)

refresh_owner_hash() {
    local root=$1
    local variable=$2
    local relative=$3
    local digest
    digest=$(sha256sum "$root/third_party/hyper/$relative" | cut -d' ' -f1)
    sed -i "s/^${variable}=.*/${variable}=${digest}/" \
        "$root/scripts/check-hyper-patches.sh"
}

refresh_h2_owner_hash() {
    local root=$1
    local variable=$2
    local relative=$3
    local digest
    digest=$(sha256sum "$root/third_party/h2/$relative" | cut -d' ' -f1)
    sed -i "s/^${variable}=.*/${variable}=${digest}/" \
        "$root/scripts/check-hyper-patches.sh"
}

mutations=0
new_case() {
    mutations=$((mutations + 1))
    CASE_ROOT="$TEST_ROOT/case-$mutations"
    cp -R "$BASELINE" "$CASE_ROOT"
}

new_case
sed -i '/^\[patch.crates-io\]/,+1d' "$CASE_ROOT/Cargo.toml"
expect_failure "$CASE_ROOT" 'removed root Hyper patch'

new_case
printf '\n[patch.example]\nother = { path = "other" }\n' >>"$CASE_ROOT/Cargo.toml"
expect_failure "$CASE_ROOT" 'added a second root patch source'

new_case
sed -i 's/version = "=1.10.1"/version = "1.10"/' "$CASE_ROOT/Cargo.toml"
expect_failure "$CASE_ROOT" 'weakened workspace Hyper version pin'

new_case
sed -i 's/features = \["client", "http1", "http2", "server"\]/features = ["full"]/' \
    "$CASE_ROOT/Cargo.toml"
expect_failure "$CASE_ROOT" 'changed the workspace Hyper feature union'

new_case
sed -i 's/hyper = { version = "=1.10.1"/hyper = { path = "third_party\/hyper", version = "=1.10.1"/' \
    "$CASE_ROOT/Cargo.toml"
expect_failure "$CASE_ROOT" 'changed workspace Hyper to a path dependency'

new_case
sed -i '/hyper.workspace = true/d' "$CASE_ROOT/crates/http-access-runtime/Cargo.toml"
expect_failure "$CASE_ROOT" 'removed runtime workspace inheritance'

new_case
sed -i '/^\[patch.crates-io\]/,+1d' "$CASE_ROOT/fixtures/consumer-harness/Cargo.toml"
expect_failure "$CASE_ROOT" 'removed consumer Hyper patch'

new_case
sed -i 's#../../third_party/hyper#../third_party/hyper#' \
    "$CASE_ROOT/fixtures/consumer-harness/Cargo.toml"
expect_failure "$CASE_ROOT" 'changed consumer Hyper patch relative path'

new_case
python3 - "$CASE_ROOT/Cargo.lock" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
anchor = 'name = "hyper"\nversion = "1.10.1"'
text = text.replace(anchor, anchor + '\nsource = "registry+https://github.com/rust-lang/crates.io-index"', 1)
path.write_text(text)
PY
expect_failure "$CASE_ROOT" 'changed root lock to registry Hyper'

new_case
python3 - "$CASE_ROOT/fixtures/consumer-harness/Cargo.lock" <<'PY'
import pathlib, re, sys
path = pathlib.Path(sys.argv[1])
source = path.read_text()
source, count = re.subn(
    r'(\[\[package\]\]\nname = "hyper"\nversion = )"1\.10\.1"',
    r'\1"1.10.0"',
    source,
    count=1,
)
if count != 1:
    raise SystemExit("missing consumer Hyper lock record")
path.write_text(source)
PY
expect_failure "$CASE_ROOT" 'changed consumer lock Hyper version'

new_case
sed -i '0,/version = "1.10.1"/s//version = "1.10.0"/' \
    "$CASE_ROOT/third_party/hyper/Cargo.toml"
expect_failure "$CASE_ROOT" 'changed vendored package version'

new_case
printf '\nmutation\n' >>"$CASE_ROOT/third_party/hyper/README.md"
expect_failure "$CASE_ROOT" 'changed an upstream-owned file'

new_case
printf 'extra\n' >"$CASE_ROOT/third_party/hyper/EXTRA"
expect_failure "$CASE_ROOT" 'added an unreviewed vendor file'

new_case
printf '\nmutation\n' >>"$CASE_ROOT/third_party/hyper/ACCESS_RUNTIME_PATCH.md"
expect_failure "$CASE_ROOT" 'changed reviewed provenance'

new_case
sed -i 's/retained only seven reviewed behavior groups/retained only six reviewed behavior groups/' \
    "$CASE_ROOT/PROVENANCE.md"
expect_failure "$CASE_ROOT" 'stale repository Hyper provenance'

new_case
sed -i 's/its seven retained behavior groups documented/its six retained behavior groups documented/' \
    "$CASE_ROOT/THIRD_PARTY_NOTICES"
expect_failure "$CASE_ROOT" 'stale repository Hyper notice'

new_case
mkdir -p "$CASE_ROOT/third_party/hyper/target/debug"
printf 'generated\n' >"$CASE_ROOT/third_party/hyper/target/debug/generated"
mkdir -p "$CASE_ROOT/third_party/h2/target/debug"
printf 'generated\n' >"$CASE_ROOT/third_party/h2/target/debug/generated"
run_gate "$CASE_ROOT" >"$TEST_ROOT/generated-target.log"
grep -Fq 'Hyper 1.10.1 local patch ownership gate passed' "$TEST_ROOT/generated-target.log"

new_case
sed -i 's/pub trait Http1OrderedBody/pub trait DisabledHttp1OrderedBody/' \
    "$CASE_ROOT/third_party/hyper/src/body/mod.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_MOD src/body/mod.rs
expect_failure "$CASE_ROOT" 'removed ordered response body extension'

new_case
sed -i 's/| "transfer-encoding"//' "$CASE_ROOT/third_party/hyper/src/body/mod.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_MOD src/body/mod.rs
expect_failure "$CASE_ROOT" 'weakened ordered trailer forbidden-field validation'

new_case
sed -i 's/validate_http1_trailer_line(line)?;/\/\/ raw line validation bypassed/' \
    "$CASE_ROOT/third_party/hyper/src/body/mod.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_MOD src/body/mod.rs
expect_failure "$CASE_ROOT" 'bypassed malformed ordered trailer-line validation'

new_case
sed -i 's/pub fn poll_data_only/pub fn poll_data_and_trailers/' \
    "$CASE_ROOT/third_party/hyper/src/body/incoming.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_INCOMING src/body/incoming.rs
expect_failure "$CASE_ROOT" 'removed narrow data-only receive API'

new_case
sed -i '0,/h2.flow_control().release_capacity(bytes.len())/s//let _ = bytes.len()/' \
    "$CASE_ROOT/third_party/hyper/src/body/incoming.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_INCOMING src/body/incoming.rs
expect_failure "$CASE_ROOT" 'removed H2 data capacity release'

new_case
sed -i 's/trailers.map(AccessRuntimeResponseTrailers::Http2)/trailers.map(|headers| AccessRuntimeResponseTrailers::Http2(headers.clone()))/' \
    "$CASE_ROOT/third_party/hyper/src/body/incoming.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_INCOMING src/body/incoming.rs
expect_failure "$CASE_ROOT" 'removed direct H2 trailer map move'

new_case
sed -i 's/trailers.map(AccessRuntimeResponseTrailers::Http2)/trailers.map(|headers| AccessRuntimeResponseTrailers::Http1Ordered(lines_from_map(headers)))/' \
    "$CASE_ROOT/third_party/hyper/src/body/incoming.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_INCOMING src/body/incoming.rs
expect_failure "$CASE_ROOT" 'converted H2 trailers into HTTP1 ordered lines'

new_case
sed -i 's/HeaderValue::from_bytes(&value\[..value_end\])/HeaderValue::from_bytes(value)/' \
    "$CASE_ROOT/third_party/hyper/src/body/incoming.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_BODY_INCOMING src/body/incoming.rs
expect_failure "$CASE_ROOT" 'removed trailing OWS normalization in ordinary Body polling'

new_case
sed -i 's/pub fn max_response_trailer_headers/pub fn disabled_response_trailer_headers/' \
    "$CASE_ROOT/third_party/hyper/src/client/conn/http1.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_CLIENT_HTTP1 src/client/conn/http1.rs
expect_failure "$CASE_ROOT" 'removed response trailer count authority API'

new_case
sed -i 's/\.set_response_trailer_limits(/.disabled_response_trailer_limits(/' \
    "$CASE_ROOT/third_party/hyper/src/client/conn/http1.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_CLIENT_HTTP1 src/client/conn/http1.rs
expect_failure "$CASE_ROOT" 'removed response trailer authority threading'

new_case
sed -i 's/values.try_reserve_exact(1)/values.reserve(1)/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/decode.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_DECODE src/proto/h1/decode.rs
expect_failure "$CASE_ROOT" 'restored infallible trailer allocation'

new_case
sed -i 's/\*allocated = next;/\/\/ charge omitted/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/decode.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_DECODE src/proto/h1/decode.rs
expect_failure "$CASE_ROOT" 'removed actual retained-capacity charge'

new_case
sed -i 's/\*trailers_cnt >= trailer_max_headers/\*trailers_cnt > trailer_max_headers/g' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/decode.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_DECODE src/proto/h1/decode.rs
expect_failure "$CASE_ROOT" 'introduced trailer count off-by-one'

new_case
sed -i '1i use http::HeaderMap;' "$CASE_ROOT/third_party/hyper/src/proto/h1/decode.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_DECODE src/proto/h1/decode.rs
expect_failure "$CASE_ROOT" 'introduced grouping into raw trailer decode'

new_case
sed -i 's/self.end_body()/Ok(())/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/conn.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_CONN src/proto/h1/conn.rs
expect_failure "$CASE_ROOT" 'removed empty or nonchunked ordered trailer end-body fallback'

new_case
python3 - "$CASE_ROOT/third_party/hyper/src/proto/h1/conn.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
source = path.read_text()
anchor = "        debug_assert!(self.can_write_body() && self.can_buffer_body());\n\n        match self.state.writing {"
replacement = "        if T::is_server() && !self.state.allow_trailer_fields {\n            return self.end_body();\n        }\n" + anchor
if source.count(anchor) < 1:
    raise SystemExit("unexpected ordered writer shape")
start = source.index("    pub(crate) fn write_ordered_trailers(")
index = source.index(anchor, start)
source = source[:index] + replacement + source[index + len(anchor):]
path.write_text(source)
PY
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_CONN src/proto/h1/conn.rs
expect_failure "$CASE_ROOT" 'restored declared Trailer allow-list suppression'

new_case
sed -i 's/if end_stream {/if false {/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/conn.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_CONN src/proto/h1/conn.rs
expect_failure "$CASE_ROOT" 'removed encoded head-only terminal acknowledgement'

new_case
sed -i 's/None => self.arm_response_body_terminal(),/None => {},/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/conn.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_CONN src/proto/h1/conn.rs
expect_failure "$CASE_ROOT" 'removed encoder-less head-only terminal acknowledgement'

new_case
sed -i 's/None => self.conn.end_body()?/None => Ok(())?/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/dispatch.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_DISPATCH src/proto/h1/dispatch.rs
expect_failure "$CASE_ROOT" 'removed absent ordered trailer end-body fallback'

new_case
sed -i 's/D::poll_http1_ordered_trailers/D::disabled_ordered_trailers/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/dispatch.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_DISPATCH src/proto/h1/dispatch.rs
expect_failure "$CASE_ROOT" 'removed post-frame ordered trailer polling'

new_case
sed -i 's/struct OrderedTrailerBuf/struct FlattenedTrailerBuf/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/encode.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_ENCODE src/proto/h1/encode.rs
expect_failure "$CASE_ROOT" 'removed scatter trailer buffer'

new_case
sed -i 's/|| lines.is_empty()//' "$CASE_ROOT/third_party/hyper/src/proto/h1/encode.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_ENCODE src/proto/h1/encode.rs
expect_failure "$CASE_ROOT" 'allowed empty ordered trailer publication'

new_case
sed -i 's/S::ResBody: Http1OrderedBody + '\''static/S::ResBody: '\''static/' \
    "$CASE_ROOT/third_party/hyper/src/server/conn/http1.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_SERVER_HTTP1 src/server/conn/http1.rs
expect_failure "$CASE_ROOT" 'removed HTTP1 server response extension bound'

new_case
sed -i '/|| msg.head.subject == StatusCode::NOT_MODIFIED/d' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/role.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_ROLE src/proto/h1/role.rs
expect_failure "$CASE_ROOT" 'removed bodyless 304 content-length preservation'

new_case
sed -i 's/debug_assert_eq!(encoder, Encoder::length(0));/debug_assert_eq!(encoder, Encoder::length(8));/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h1/role.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_ROLE src/proto/h1/role.rs
expect_failure "$CASE_ROOT" 'changed bodyless 304 encoder invariant'

new_case
python3 - "$CASE_ROOT/third_party/hyper/src/proto/h1/role.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
source = path.read_text()
anchor = "StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED"
if source.count(anchor) != 2:
    raise SystemExit("unexpected Hyper classification shape")
index = source.rfind(anchor)
source = source[:index] + "StatusCode::NO_CONTENT" + source[index + len(anchor):]
path.write_text(source)
PY
refresh_owner_hash "$CASE_ROOT" EXPECTED_H1_ROLE src/proto/h1/role.rs
expect_failure "$CASE_ROOT" 'changed only the 304 content-length classification'

new_case
sed -i 's/let declared_length = headers::content_length_parse_all(res.headers());/let declared_length = None;/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/server.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_SERVER src/proto/h2/server.rs
expect_failure "$CASE_ROOT" 'removed server response declared-length threading'

new_case
sed -i 's/me.body_tx.reserve_capacity(1);/me.body_tx.reserve_capacity(0);/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/mod.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_MOD src/proto/h2/mod.rs
expect_failure "$CASE_ROOT" 'removed declared-response EOF capacity acquisition'

new_case
sed -i '0,/me.body_tx.reserve_capacity(0);/s//\/\/ capacity probe retained/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/mod.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_MOD src/proto/h2/mod.rs
expect_failure "$CASE_ROOT" 'retained speculative EOF probe capacity'

new_case
check_hyper_behavior "$CASE_ROOT" \
    'proto::h2::tests::declared_pending_eof_releases_connection_capacity_for_sibling'

new_case
sed -i 's/remaining.checked_sub(len)/remaining.saturating_sub(len).into()/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/mod.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_MOD src/proto/h2/mod.rs
expect_failure "$CASE_ROOT" 'made response length overshoot enter the EOF gate'

new_case
sed -i 's/if !\*me.finished/if *me.finished/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/server.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_SERVER src/proto/h2/server.rs
expect_failure "$CASE_ROOT" 'cancelled completed H2 streams'

new_case
sed -i '0,/finished: false/s//finished: true/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/server.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_SERVER src/proto/h2/server.rs
expect_failure "$CASE_ROOT" 'initialized H2 stream as completed'

new_case
sed -i 's/finished = true/finished = false/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/server.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_SERVER src/proto/h2/server.rs
expect_failure "$CASE_ROOT" 'failed to mark ready H2 stream completed'

new_case
sed -i '0,/send_reset(Reason::CANCEL)/s//send_reset(Reason::INTERNAL_ERROR)/' \
    "$CASE_ROOT/third_party/hyper/src/proto/h2/server.rs"
refresh_owner_hash "$CASE_ROOT" EXPECTED_H2_SERVER src/proto/h2/server.rs
expect_failure "$CASE_ROOT" 'changed unfinished H2 stream reset reason'

new_case
printf '\nmutation\n' >>"$CASE_ROOT/third_party/h2/README.md"
expect_failure "$CASE_ROOT" 'changed an h2 upstream-owned file'

new_case
sed -i 's/state.defer_terminal_transport_completion()/state.defer_transport_completion()/' \
    "$CASE_ROOT/crates/http-access-runtime/src/downstream_publication.rs"
expect_failure "$CASE_ROOT" 'let H1 terminal arming cross the response-head fence'

for queue in pending terminal; do
    new_case
    sed -i "s/${queue}: Arc<std::sync::Mutex<VecDeque<QueuedSegmentLease>>>/${queue}: Arc<std::sync::Mutex<VecDeque<QueuedSegmentState>>>/" \
        "$CASE_ROOT/crates/http-access-runtime/src/downstream_publication.rs"
    expect_failure "$CASE_ROOT" "removed consumer lease ownership from the ${queue} queue"
done

new_case
sed -i 's/\.map(QueuedSegmentLease::into_terminal_hyper)/.map(QueuedSegmentLease::into_hyper)/' \
    "$CASE_ROOT/crates/http-access-runtime/src/downstream_publication.rs"
expect_failure "$CASE_ROOT" 'used DATA acceptance for the terminal lease handoff'

for completion in defer_transport_completion defer_terminal_transport_completion; do
    new_case
    python3 - "$CASE_ROOT/crates/http-access-runtime/src/downstream_publication.rs" "$completion" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
source = path.read_text()
anchor = f"let segment = self.state.{sys.argv[2]}();\n        self.disarm();"
if source.count(anchor) != 1:
    raise SystemExit("unexpected Runtime lease handoff shape")
path.write_text(source.replace(anchor, anchor.split("\n", 1)[0], 1))
PY
    expect_failure "$CASE_ROOT" "kept the lease armed after ${completion} transferred ownership"
done

new_case
python3 - "$CASE_ROOT/crates/http-access-runtime/src/downstream_publication.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
source = path.read_text()
anchor = "let segment = self.state.defer_terminal_transport_completion();\n        self.disarm();"
replacement = "self.disarm();\n        let segment = self.state.defer_terminal_transport_completion();"
if source.count(anchor) != 1:
    raise SystemExit("unexpected Runtime terminal lease handoff shape")
path.write_text(source.replace(anchor, replacement, 1))
PY
expect_failure "$CASE_ROOT" 'disarmed the terminal lease before creating its transport callback'

new_case
sed -i 's/self.state.cancel();/\/\/ consumer cancellation omitted/' \
    "$CASE_ROOT/crates/http-access-runtime/src/downstream_publication.rs"
expect_failure "$CASE_ROOT" 'removed negative acknowledgement when an armed lease drops'

new_case
printf 'extra\n' >"$CASE_ROOT/third_party/h2/.ignored-extra"
expect_failure "$CASE_ROOT" 'added an ignored but unreviewed h2 vendor file'

new_case
printf '\nmutation\n' >>"$CASE_ROOT/third_party/h2/ACCESS_RUNTIME_PATCH.md"
expect_failure "$CASE_ROOT" 'changed reviewed h2 patch provenance'

new_case
printf '\n# mutation\n' >>"$CASE_ROOT/third_party/h2/Cargo.lock"
expect_failure "$CASE_ROOT" 'changed the archive-owned h2 lock file'

new_case
printf '\n' >>"$CASE_ROOT/third_party/h2/.cargo_vcs_info.json"
expect_failure "$CASE_ROOT" 'changed the archive-owned h2 VCS metadata'

new_case
sed -i 's/!self.buf.has_remaining() && !frame.payload().has_remaining()/!frame.payload().has_remaining()/' \
    "$CASE_ROOT/third_party/h2/src/codec/framed_write.rs"
refresh_h2_owner_hash "$CASE_ROOT" EXPECTED_H2_FRAMED_WRITE src/codec/framed_write.rs
expect_failure "$CASE_ROOT" 'dropped retained small DATA from the transport buffer'

printf 'Hyper 1.10.1 patch mutation tests passed (%d mutations)\n' "$mutations"
