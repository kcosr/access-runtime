# Access Runtime h2 Patch

This directory starts from the exact crates.io h2 0.4.16 archive with
SHA-256
`a9f37a958b41b3b19ee2707c06439c0e9e547e847223eb791ecb0cb821c65e27`.
The archive's `.cargo_vcs_info.json`, `Cargo.lock`, and upstream MIT license
are retained unchanged.

Access Runtime carries one private, direction-neutral transport behavior
group. A doc-hidden `AccessRuntimeTransportCompletion` may be attached to a
selected outbound DATA frame through `SendStream::access_runtime_send_data` or
to terminal trailers through `SendStream::access_runtime_send_trailers`.
Marked frames report acceptance at h2's irreversible scheduling boundary,
report successful completion only after the applicable underlying
`poll_flush` succeeds, and report failure on reset, cancellation, or I/O
error. The codec owns written completion callbacks across every ordinary
flush, shutdown, and `Sink::poll_close` path, so a written frame cannot be
reported failed merely because stream reclamation is skipped during close.
Small marked DATA retains its payload even below h2's ordinary chaining
threshold; unmarked traffic preserves the upstream copy/chaining behavior and
thresholds. A marked empty end-of-stream DATA frame provides the same exact
terminal acknowledgement when no trailers exist.

Completion callbacks execute synchronously on h2's connection task. They must
be non-blocking and must not call or wait on h2 handles. h2 catches callback
panics at the private boundary.

The behavior is owned only by these nine Rust files:

- `src/lib.rs`: the doc-hidden callback carrier;
- `src/frame/data.rs`: optional completion ownership and final-fragment state
  on DATA frames;
- `src/frame/headers.rs`: optional completion ownership on terminal HEADERS;
- `src/share.rs`: the private marked DATA and trailer send entry points;
- `src/proto/streams/streams.rs`: completion attachment after checked stream
  admission;
- `src/proto/streams/send.rs`: checked trailer acceptance before scheduling;
- `src/proto/streams/prioritize.rs`: DATA acceptance, final-fragment marking,
  and stream-state reclaim;
- `src/codec/mod.rs`: codec forwarding; and
- `src/codec/framed_write.rs`: scoped retained-payload encoding, including the
  small-DATA regression guard, plus complete DATA and HEADERS flush-completion
  ownership.

`ACCESS_RUNTIME_PATCH.md` is the only additional non-upstream file.
