#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
VENDOR="$ROOT/third_party/hyper"
H2_VENDOR="$ROOT/third_party/h2"

EXPECTED_UPSTREAM_TREE=5ae8350ddc7f8d4ad18550895f8dbb30ba21cdfe4d37d15a61884d57e6b2f230
EXPECTED_PROVENANCE=1656aea4846460bd211b160012efaa861fedb0269ca6410a0fd68fb00ae49d65
EXPECTED_BODY_MOD=4617a83496761d290f0c47c6a00791d336d47f4939f37d7fde6ace48887c6f32
EXPECTED_BODY_INCOMING=3bbfdcd6e1e0ff09d768468ef4ccef604fb1df55cf7e5a75f4ac6076467388bd
EXPECTED_CLIENT_HTTP1=31286f9262a00083e6cec895e1b5b7190c60042b1f52db528286e4915cbe9138
EXPECTED_H1_DECODE=25b192237629b1c42d35eef0ce74b1c21ba825ebd15b85535133718ccdeb8ea2
EXPECTED_H1_CONN=60e41e1fbe93f71a9a22791ed7e1134a0f49fffb2c84310597e3642cb61dceda
EXPECTED_H1_IO=33c4bfeaa58b5e600b2b882c3671f12820e7292055ff40af67903434be25afd7
EXPECTED_H1_DISPATCH=5c649a7932e7c3a78ea0e63a0ff3d552d90e805d692374a9198ad6724c96fb45
EXPECTED_H1_ENCODE=57344bcc6731fc6e95baa1a137beb3f1d4d4f84a5aabe09cd1433a4baa1fcba9
EXPECTED_SERVER_HTTP1=bbc978d6cec9a7707a28b85c098ca55cdc029beee2abe9809ec271effe30189d
EXPECTED_H1_ROLE=d2661f363cca3334788b72e9ee67291e2d2d4f2d2006dbbad9a1b67df5848978
EXPECTED_H2_CLIENT=9448eab6a1bb19a6c3cf7117513497f9eddfbcf20bd4e6d0d5cfd1b67605c773
EXPECTED_H2_MOD=c071e7b252c0abb28a33ba79c804ad53c5a380cbbfce373b99409c15f15b4f0b
EXPECTED_H2_SERVER=1f2940ff9e3e057ee1f170888e5eb30b1ad6f1fd55c889236138265a1801cd98
EXPECTED_H2_UPSTREAM_TREE=2a24a0c6f08317cf50373cf3b19371d6aa161bbf4e0fc5854657c33d053287c0
EXPECTED_H2_CARGO_VCS_INFO=792f3c47c2c302cc90f671f4e26542e743086293aafe662ba832d5aec3ce7470
EXPECTED_H2_CARGO_LOCK=6f3c1db9a71c4d7c0cf60f4a415e66d601fcfebc23d8a83db71bb620719b31a5
EXPECTED_H2_PROVENANCE=f50f64eebed449e23aaaac65deca800ea6b7f1a3253bbbe2be21a09dcf6d302b
EXPECTED_H2_LIB=ca751feb2f982be9c4876e8bad5f81e1edb15cde322e33e33b6195aac0a10f1d
EXPECTED_H2_FRAME_DATA=2708edf6ff2d2c8fecd265ad8e8e2f8c307f89d058f258b8ea72b9ad1849c598
EXPECTED_H2_FRAME_HEADERS=dc7c6c0ad2de64f811b8651d9ec92abe6dcd4de933b18f8f045e3af6e6a5415e
EXPECTED_H2_SHARE=b739cadf159372ac2a233f5fcd97b2a046027ded9ad3f07e1afe6cdddaf70e4b
EXPECTED_H2_STREAMS=b47d085ada9f5b618423f47fe3897754fecfd104319de340b5f0700c9dd5168c
EXPECTED_H2_SEND=5e381edbadd2dfba1cec4f4f8db65bd41ac4a4b165e4a188c2332ae87ecdbe77
EXPECTED_H2_PRIORITIZE=c812302c1254f249a2d3350a9f2d276bafad1ae3b0504784eae1df85322e32b9
EXPECTED_H2_CODEC=806fc32706d789f8e48a6867df014d945c438334e981205ff8f43d5b7f8ce0ef
EXPECTED_H2_FRAMED_WRITE=62bea65950054e25dfd170e0c38e589dcfa8d4ab3e5355d22fee66da7dcb91c5

fail() {
    printf 'Hyper 1.10.1 patch ownership violation: %s\n' "$1" >&2
    exit 1
}

python3 - "$ROOT" <<'PY'
import hashlib
import pathlib
import re
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
vendor = root / "third_party/hyper"
h2_vendor = root / "third_party/h2"
runtime_publication = (
    root / "crates/http-access-runtime/src/downstream_publication.rs"
).read_text(encoding="utf-8")


def fail(message: str) -> None:
    print(f"Hyper 1.10.1 patch ownership violation: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_toml(path: pathlib.Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read {path.relative_to(root)}: {error}")


root_manifest = load_toml(root / "Cargo.toml")
workspace = root_manifest.get("workspace", {})
expected_hyper = {
    "version": "=1.10.1",
    "default-features": False,
    "features": ["client", "http1", "http2", "server"],
}
if workspace.get("dependencies", {}).get("hyper") != expected_hyper:
    fail("workspace Hyper dependency must be registry-style, exact 1.10.1, and use the reviewed feature union")
if root_manifest.get("patch") != {
    "crates-io": {
        "h2": {"path": "third_party/h2"},
        "hyper": {"path": "third_party/hyper"},
    }
}:
    fail("the root Cargo patch must map the reviewed h2 and Hyper trees")
if "replace" in root_manifest:
    fail("Cargo replace entries are forbidden")
for relative in ("third_party/h2", "third_party/hyper"):
    if relative not in workspace.get("exclude", []):
        fail(f"vendored {relative} must remain outside workspace membership")

runtime_manifest = load_toml(root / "crates/http-access-runtime/Cargo.toml")
if runtime_manifest.get("dependencies", {}).get("hyper") != {"workspace": True}:
    fail("http-access-runtime must inherit the workspace Hyper dependency")

consumer_manifest = load_toml(root / "fixtures/consumer-harness/Cargo.toml")
if consumer_manifest.get("patch") != {
    "crates-io": {
        "h2": {"path": "../../third_party/h2"},
        "hyper": {"path": "../../third_party/hyper"},
    }
}:
    fail("the standalone consumer workspace must patch reviewed h2 and Hyper trees")
if "replace" in consumer_manifest:
    fail("consumer Cargo replace entries are forbidden")

vendor_manifest = load_toml(vendor / "Cargo.toml")
package = vendor_manifest.get("package", {})
if package.get("name") != "hyper" or package.get("version") != "1.10.1":
    fail("vendored crate must be exactly Hyper 1.10.1")
h2_manifest = load_toml(h2_vendor / "Cargo.toml")
h2_package = h2_manifest.get("package", {})
if h2_package.get("name") != "h2" or h2_package.get("version") != "0.4.16":
    fail("vendored crate must be exactly h2 0.4.16")

for relative in ("Cargo.lock", "fixtures/consumer-harness/Cargo.lock"):
    lock = load_toml(root / relative)
    packages = [package for package in lock.get("package", []) if package.get("name") == "hyper"]
    if len(packages) != 1 or packages[0].get("version") != "1.10.1":
        fail(f"{relative} must resolve exactly one Hyper 1.10.1 package")
    if "source" in packages[0] or "checksum" in packages[0]:
        fail(f"{relative} Hyper package must resolve through the local patch")
    h2_packages = [package for package in lock.get("package", []) if package.get("name") == "h2"]
    if len(h2_packages) != 1 or h2_packages[0].get("version") != "0.4.16":
        fail(f"{relative} must resolve exactly one h2 0.4.16 package")
    if "source" in h2_packages[0] or "checksum" in h2_packages[0]:
        fail(f"{relative} h2 package must resolve through the local patch")

note = (vendor / "ACCESS_RUNTIME_PATCH.md").read_text(encoding="utf-8")
for fragment in (
    "exact crates.io Hyper 1.10.1 archive",
    "55281c53a1894c864990125767da440a4e630446785086f52523b20033b74498",
    "exactly seven private transport behavior groups",
    "304 Not Modified",
    "RST_STREAM(CANCEL)",
    "data-only and",
    "ordered-trailer polling",
    "does not require a predeclared `Trailer` field",
    "one-byte capacity probe is released before polling the producer",
    "continues polling the transport read side",
    "Clean EOF closes only the read half",
    "a read error closes both halves",
    "only thirteen Rust files",
    "first successful nonzero socket write",
    "When a response is head-only",
    "accepts response HEADERS",
    "No local patch is retained in `src/client/conn/http2.rs`",
):
    if fragment not in note:
        fail(f"patch provenance must document: {fragment}")

provenance = (root / "PROVENANCE.md").read_text(encoding="utf-8")
notices = (root / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")
if "retained only seven reviewed behavior groups" not in provenance:
    fail("repository provenance must document seven retained Hyper behavior groups")
if "declared-length HTTP/2 response completion backpressure" not in provenance:
    fail("repository provenance must document declared-length H2 backpressure")
if "its seven retained behavior groups documented" not in notices:
    fail("repository notices must document seven retained Hyper behavior groups")

h2_note = (h2_vendor / "ACCESS_RUNTIME_PATCH.md").read_text(encoding="utf-8")
for fragment in (
    "exact crates.io h2 0.4.16 archive",
    "a9f37a958b41b3b19ee2707c06439c0e9e547e847223eb791ecb0cb821c65e27",
    "direction-neutral transport behavior",
    "AccessRuntimeTransportCompletion",
    "access_runtime_send_data",
    "access_runtime_send_trailers",
    "applicable underlying",
    "non-blocking",
    "only by these nine Rust files",
):
    if fragment not in h2_note:
        fail(f"h2 patch provenance must document: {fragment}")
if "Patched h2 transport acknowledgements" not in provenance:
    fail("repository provenance must document the patched h2 transport seam")
if "third_party/h2/ACCESS_RUNTIME_PATCH.md" not in notices:
    fail("repository notices must document the vendored h2 patch")
for fragment in (
    "fn defer_terminal_transport_completion(&self)",
    "accepted_for_terminal_transport",
    "pending: Arc<std::sync::Mutex<VecDeque<QueuedSegmentLease>>>",
    "terminal: Arc<std::sync::Mutex<VecDeque<QueuedSegmentLease>>>",
    ".map(QueuedSegmentLease::into_hyper)",
    ".map(QueuedSegmentLease::into_terminal_hyper)",
    "if self.armed {\n            self.state.cancel();",
    "terminal_transport_acceptance_does_not_cross_first_byte_fence",
):
    if fragment not in runtime_publication:
        fail(f"Runtime publication must retain reviewed behavior: {fragment}")
for method, completion in (
    ("into_hyper", "defer_transport_completion"),
    ("into_terminal_hyper", "defer_terminal_transport_completion"),
):
    transfer = (
        f"fn {method}(mut self) -> hyper::body::AccessRuntimeBodySegment {{\n"
        f"        let segment = self.state.{completion}();\n"
        "        self.disarm();\n"
        "        segment\n"
        "    }"
    )
    if transfer not in runtime_publication:
        fail(f"Runtime {method} must create its transport callback before disarming the lease")

h2_sources = {
    relative: (h2_vendor / relative).read_text(encoding="utf-8")
    for relative in (
        "src/lib.rs",
        "src/frame/data.rs",
        "src/frame/headers.rs",
        "src/share.rs",
        "src/proto/streams/streams.rs",
        "src/proto/streams/send.rs",
        "src/proto/streams/prioritize.rs",
        "src/codec/mod.rs",
        "src/codec/framed_write.rs",
    )
}


def require_h2(relative: str, *fragments: str) -> None:
    for fragment in fragments:
        if fragment not in h2_sources[relative]:
            fail(f"h2 {relative} must retain reviewed behavior: {fragment}")


require_h2(
    "src/lib.rs",
    "pub struct AccessRuntimeTransportCompletion",
    "fn accepted(&self)",
    "fn succeeded(&mut self)",
    "std::panic::catch_unwind",
    "must not call or wait on any h2 handle",
    "callback(false)",
)
require_h2(
    "src/frame/data.rs",
    "access_runtime_completion: Option<crate::AccessRuntimeTransportCompletion>",
    "retain_payload_until_transport_flush",
    "mark_access_runtime_completion_final_fragment",
    "take_flush_completion",
    "accept_access_runtime_transport",
)
require_h2(
    "src/frame/headers.rs",
    "access_runtime_completion: Option<crate::AccessRuntimeTransportCompletion>",
    "accept_access_runtime_transport",
    "take_access_runtime_completion",
)
require_h2(
    "src/share.rs",
    "pub fn access_runtime_send_data",
    "pub fn access_runtime_send_trailers",
)
require_h2(
    "src/proto/streams/streams.rs",
    "access_runtime_send_data",
    "access_runtime_send_trailers",
    "frame.set_access_runtime_completion(completion)",
)
require_h2(
    "src/proto/streams/send.rs",
    "frame.accept_access_runtime_transport()",
    "send_trailers -- queuing",
)
require_h2(
    "src/proto/streams/prioritize.rs",
    "frame.accept_access_runtime_transport()",
    "frame.mark_access_runtime_completion_final_fragment",
)
require_h2(
    "src/codec/framed_write.rs",
    "v.retain_payload_until_transport_flush() || len >= self.chain_threshold",
    "!self.buf.has_remaining() && !frame.payload().has_remaining()",
    "retained_small_data_flushes_header_and_payload",
    "active_headers_completions",
    "take_access_runtime_completion",
    "unflushed_completions",
    "completion.succeeded();",
    "marked_data_completes_only_after_underlying_flush_succeeds",
    "marked_data_reports_failure_when_underlying_flush_fails",
    "shutdown_harvests_marked_data_completion",
)

sources = {
    relative: (vendor / relative).read_text(encoding="utf-8")
    for relative in (
        "src/body/mod.rs",
        "src/body/incoming.rs",
        "src/client/conn/http1.rs",
        "src/proto/h1/decode.rs",
        "src/proto/h1/conn.rs",
        "src/proto/h1/io.rs",
        "src/proto/h1/dispatch.rs",
        "src/proto/h1/encode.rs",
        "src/server/conn/http1.rs",
        "src/proto/h1/role.rs",
        "src/proto/h2/client.rs",
        "src/proto/h2/mod.rs",
        "src/proto/h2/server.rs",
    )
}


def require(relative: str, *fragments: str) -> None:
    for fragment in fragments:
        if fragment not in sources[relative]:
            fail(f"{relative} must retain reviewed behavior: {fragment}")


require(
    "src/body/mod.rs",
    "pub enum AccessRuntimeResponseTrailers",
    "Http1Ordered(Vec<Vec<u8>>)",
    "Http2(http::HeaderMap)",
    "pub fn from_lines(lines: Vec<Vec<u8>>)",
    "pub trait Http1OrderedBody: Body",
    "std::panic::catch_unwind",
    "must not call or wait on h2",
    "fn poll_http1_ordered_trailers(",
    '"authorization"',
    '"set-cookie"',
    '"connection"',
    '"transfer-encoding"',
)
if "for line in &lines {\n            validate_http1_trailer_line(line)?;" not in sources[
    "src/body/mod.rs"
]:
    fail("ordered trailer construction must validate every raw field line")
require(
    "src/body/incoming.rs",
    "pub fn poll_data_only(",
    "pub fn poll_ordered_trailers(",
    "h2.flow_control().release_capacity(bytes.len())",
    "trailers.map(AccessRuntimeResponseTrailers::Http2)",
    "Frame::trailers(map_from_lines(lines))",
    "HeaderValue::from_bytes(&value[..value_end])",
)
data_only = sources["src/body/incoming.rs"].split("pub fn poll_data_only(", 1)[1].split(
    "pub fn poll_ordered_trailers(", 1
)[0]
if "trailers_rx" in data_only or "poll_trailers" in data_only:
    fail("poll_data_only must not consume HTTP/1 or HTTP/2 trailers")
if "h2.flow_control().release_capacity(bytes.len())" not in data_only:
    fail("poll_data_only must release H2 flow-control capacity for consumed data")

require(
    "src/client/conn/http1.rs",
    "response_trailer_max_headers",
    "response_trailer_max_bytes",
    "pub fn max_response_trailer_headers(&mut self, max: usize)",
    "pub fn max_response_trailer_bytes(&mut self, max: usize)",
    ".set_response_trailer_limits(",
)
require(
    "src/proto/h1/decode.rs",
    "DecodedFrame::OrderedTrailers",
    "Vec<Vec<u8>>",
    "values.try_reserve_exact(1)",
    "*allocated = next;\n    if next > limit",
    "if *trailers_cnt >= trailer_max_headers",
    "decoded_trailers.lines.push(line)",
    "byte_authority_is_actual_capacity_and_rejects_one_over",
)
if "HeaderMap" in sources["src/proto/h1/decode.rs"]:
    fail("HTTP/1 decode must not group ordered trailers through HeaderMap")

require(
    "src/proto/h1/conn.rs",
    "pub(crate) enum BodyFrame",
    "OrderedTrailers(DecodedTrailers)",
    "pub(crate) fn set_response_trailer_limits(",
    "pub(crate) fn write_ordered_trailers(",
    "if let Some(enc_buf) = encoder.encode_ordered_trailers(trailers)",
    "self.end_body()",
    "if self.state.allow_half_close {",
    "self.state.close_read();",
    "busy_half_close_eof_preserves_the_response_write_half",
    "busy_half_close_read_error_closes_the_response",
)
write_head = sources["src/proto/h1/conn.rs"].split(
    "pub(crate) fn write_head(", 1
)[1].split("fn encode_head(", 1)[0]
for fragment in (
    "let end_stream = encoder.is_eof();",
    "if end_stream {\n                    self.arm_response_body_terminal();",
    "None => self.arm_response_body_terminal(),",
):
    if fragment not in write_head:
        fail(f"HTTP/1 head-only terminal acknowledgement must retain: {fragment}")
require(
    "src/proto/h1/io.rs",
    "arm_response_publication",
    "response_publications",
    "publication.bytes_before < count",
    "publication.callback.notify();",
)
ordered_writer = sources["src/proto/h1/conn.rs"].split(
    "pub(crate) fn write_ordered_trailers(", 1
)[1].split("pub(crate) fn write_body_and_end", 1)[0]
if "allow_trailer_fields" in ordered_writer:
    fail("dynamic ordered trailers must not require a predeclared Trailer field list")
require(
    "src/proto/h1/dispatch.rs",
    "body.try_send_ordered_trailers(trailers.lines)",
    "let item = ready!(body.as_mut().poll_frame(cx));",
    "D::poll_http1_ordered_trailers(body.as_mut(), cx)",
    "Some(trailers) => self.conn.write_ordered_trailers(trailers)?",
    "None => self.conn.end_body()?",
)
dispatch = sources["src/proto/h1/dispatch.rs"]
if dispatch.index("let item = ready!(body.as_mut().poll_frame(cx));") > dispatch.index(
    "D::poll_http1_ordered_trailers(body.as_mut(), cx)"
):
    fail("ordinary body frames must be exhausted before ordered trailer polling")

require(
    "src/proto/h1/encode.rs",
    "struct OrderedTrailerBuf",
    "BufKind::OrderedTrailers(OrderedTrailerBuf",
    "impl Buf for OrderedTrailerBuf",
    "fn chunks_vectored",
    "if !matches!(self.kind, Kind::Chunked(_)) || lines.is_empty()",
    "ordered_trailers_preserve_storage_and_global_order",
    "empty_and_fixed_length_ordered_trailers_publish_nothing",
)
if "fields.extend_from_slice" in sources["src/proto/h1/encode.rs"]:
    fail("ordered trailer publication must not flatten field allocations")

require(
    "src/server/conn/http1.rs",
    "use crate::body::{Body, Http1OrderedBody, Incoming as IncomingBody};",
    "B: Body + Http1OrderedBody + 'static",
    "S::ResBody: Http1OrderedBody + 'static",
)
require(
    "src/proto/h1/role.rs",
    "|| msg.head.subject == StatusCode::NOT_MODIFIED",
    "debug_assert_eq!(encoder, Encoder::length(0));",
    "StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED",
    "if !Server::can_have_body(msg.req_method, msg.head.subject)",
)
if sources["src/proto/h1/role.rs"].count(
    "StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED"
) != 2:
    fail("upstream body and content-length classifications for 304 must remain unchanged")
require(
    "src/proto/h2/client.rs",
    "AccessRuntimeBodyPublication",
    "body_publication,",
    "PipeToSendStream::new_with_declared_length_and_publication(",
)
require(
    "src/proto/h2/mod.rs",
    "declared_remaining: Option<u64>",
    "Self::new_with_declared_length_and_publication(stream, tx, declared_remaining, None)",
    "fn new_with_declared_length(",
    "fn new_with_declared_length_and_publication(",
    "if matches!(me.declared_remaining, Some(0)) {",
    "if me.body_tx.capacity() == 0 {",
    "me.body_tx.reserve_capacity(1);",
    "me.body_tx.reserve_capacity(0);",
    "remaining.checked_sub(len)",
    "declared_empty_body_does_not_poll_eof_at_zero_window",
    "declared_exact_body_does_not_poll_eof_after_final_window_byte",
    "declared_pending_eof_releases_connection_capacity_for_sibling",
    "body_publication: Option<crate::body::AccessRuntimeBodyPublication>",
    "publication.next_segment()",
    "publication.next_terminal()",
    "access_runtime_send_data",
    "access_runtime_send_trailers",
)
eof_gate = sources["src/proto/h2/mod.rs"].split(
    "// Once a declared response body is complete", 1
)[1].split("match ready!(me.stream.as_mut().poll_frame(cx))", 1)[0]
for fragment in (
    "me.body_tx.reserve_capacity(1);",
    "me.body_tx.poll_capacity(cx)",
    "me.body_tx.reserve_capacity(0);",
):
    if fragment not in eof_gate:
        fail(f"declared-response EOF gate must retain: {fragment}")
if eof_gate.index("me.body_tx.reserve_capacity(1);") > eof_gate.index(
    "me.body_tx.poll_capacity(cx)"
):
    fail("declared-response EOF gate must request capacity before polling it")
if eof_gate.index("me.body_tx.poll_capacity(cx)") > eof_gate.index(
    "me.body_tx.reserve_capacity(0);"
):
    fail("declared-response EOF gate must release its probe only after capacity arrives")

require(
    "src/proto/h2/server.rs",
    "finished: bool",
    "if !*me.finished",
    "me.reply.send_reset(Reason::CANCEL);",
    "finished: false",
    "if result.is_ready()",
    "*self.as_mut().project().finished = true;",
    "let declared_length = headers::content_length_parse_all(res.headers());",
    "pipe: PipeToSendStream::new_with_declared_length_and_publication(",
    "declared_length,",
    "AccessRuntimeResponsePublication",
    "AccessRuntimeBodyPublication",
    "publication.notify();",
    "body_publication,",
)
PY

verify_digest() {
    local relative=$1
    local expected=$2
    local actual
    actual=$(sha256sum "$VENDOR/$relative" | cut -d' ' -f1)
    [[ $actual == "$expected" ]] || fail "$relative differs from the reviewed implementation"
}

verify_h2_digest() {
    local relative=$1
    local expected=$2
    local actual
    actual=$(sha256sum "$H2_VENDOR/$relative" | cut -d' ' -f1)
    [[ $actual == "$expected" ]] || fail "h2 $relative differs from the reviewed implementation"
}

actual_h2_upstream_tree=$(
    cd "$H2_VENDOR"
    find . -path './target' -prune -o -type f \
        ! -path './ACCESS_RUNTIME_PATCH.md' \
        ! -path './src/lib.rs' \
        ! -path './src/frame/data.rs' \
        ! -path './src/frame/headers.rs' \
        ! -path './src/share.rs' \
        ! -path './src/proto/streams/streams.rs' \
        ! -path './src/proto/streams/send.rs' \
        ! -path './src/proto/streams/prioritize.rs' \
        ! -path './src/codec/mod.rs' \
        ! -path './src/codec/framed_write.rs' \
        -print0 \
        | sort -z \
        | while IFS= read -r -d '' file; do
            printf '%s  %s\n' "$(sha256sum "$file" | cut -d' ' -f1)" "$file"
        done \
        | sha256sum \
        | cut -d' ' -f1
)
[[ $actual_h2_upstream_tree == "$EXPECTED_H2_UPSTREAM_TREE" ]] \
    || fail 'vendored h2 tree differs from the exact archive outside the nine patch owners'

verify_h2_digest ACCESS_RUNTIME_PATCH.md "$EXPECTED_H2_PROVENANCE"
verify_h2_digest .cargo_vcs_info.json "$EXPECTED_H2_CARGO_VCS_INFO"
verify_h2_digest Cargo.lock "$EXPECTED_H2_CARGO_LOCK"
verify_h2_digest src/lib.rs "$EXPECTED_H2_LIB"
verify_h2_digest src/frame/data.rs "$EXPECTED_H2_FRAME_DATA"
verify_h2_digest src/frame/headers.rs "$EXPECTED_H2_FRAME_HEADERS"
verify_h2_digest src/share.rs "$EXPECTED_H2_SHARE"
verify_h2_digest src/proto/streams/streams.rs "$EXPECTED_H2_STREAMS"
verify_h2_digest src/proto/streams/send.rs "$EXPECTED_H2_SEND"
verify_h2_digest src/proto/streams/prioritize.rs "$EXPECTED_H2_PRIORITIZE"
verify_h2_digest src/codec/mod.rs "$EXPECTED_H2_CODEC"
verify_h2_digest src/codec/framed_write.rs "$EXPECTED_H2_FRAMED_WRITE"

actual_upstream_tree=$(
    cd "$VENDOR"
    find . -path './target' -prune -o -type f \
        ! -path './ACCESS_RUNTIME_PATCH.md' \
        ! -path './src/body/mod.rs' \
        ! -path './src/body/incoming.rs' \
        ! -path './src/client/conn/http1.rs' \
        ! -path './src/proto/h1/decode.rs' \
        ! -path './src/proto/h1/conn.rs' \
        ! -path './src/proto/h1/io.rs' \
        ! -path './src/proto/h1/dispatch.rs' \
        ! -path './src/proto/h1/encode.rs' \
        ! -path './src/server/conn/http1.rs' \
        ! -path './src/proto/h1/role.rs' \
        ! -path './src/proto/h2/client.rs' \
        ! -path './src/proto/h2/mod.rs' \
        ! -path './src/proto/h2/server.rs' \
        -print0 \
        | sort -z \
        | while IFS= read -r -d '' file; do
            printf '%s  %s\n' "$(sha256sum "$file" | cut -d' ' -f1)" "$file"
        done \
        | sha256sum \
        | cut -d' ' -f1
)
[[ $actual_upstream_tree == "$EXPECTED_UPSTREAM_TREE" ]] \
    || fail 'vendored tree differs from the exact archive outside the thirteen patch owners'

verify_digest ACCESS_RUNTIME_PATCH.md "$EXPECTED_PROVENANCE"
verify_digest src/body/mod.rs "$EXPECTED_BODY_MOD"
verify_digest src/body/incoming.rs "$EXPECTED_BODY_INCOMING"
verify_digest src/client/conn/http1.rs "$EXPECTED_CLIENT_HTTP1"
verify_digest src/proto/h1/decode.rs "$EXPECTED_H1_DECODE"
verify_digest src/proto/h1/conn.rs "$EXPECTED_H1_CONN"
verify_digest src/proto/h1/io.rs "$EXPECTED_H1_IO"
verify_digest src/proto/h1/dispatch.rs "$EXPECTED_H1_DISPATCH"
verify_digest src/proto/h1/encode.rs "$EXPECTED_H1_ENCODE"
verify_digest src/server/conn/http1.rs "$EXPECTED_SERVER_HTTP1"
verify_digest src/proto/h1/role.rs "$EXPECTED_H1_ROLE"
verify_digest src/proto/h2/client.rs "$EXPECTED_H2_CLIENT"
verify_digest src/proto/h2/mod.rs "$EXPECTED_H2_MOD"
verify_digest src/proto/h2/server.rs "$EXPECTED_H2_SERVER"

printf 'Hyper 1.10.1 local patch ownership gate passed\n'
