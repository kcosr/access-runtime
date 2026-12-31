# Server-response stream relay fixtures

`vectors.txt` is the product-neutral five-byte response-envelope corpus. Each
line contains:

```text
profile|message-coding|envelope-hex|expected-kind-or-error|expected-inner-hex
```

The relay exposes only `expected-inner-hex` to a server-message hook; the five
envelope bytes remain Runtime-owned. Connect end-stream envelopes are observable
terminal facts and never active-hook input.

`captured-cases.tsv` is the acceptance interface for sanitized captured traffic:

```text
case-id<TAB>profile<TAB>message-coding<TAB>body-file<TAB>data-message-count<TAB>connect-end-stream-count
```

`body-file` is relative to this directory and must contain the exact HTTP
response DATA bytes, including five-byte Connect/gRPC envelopes. The Runtime
test feeds those bytes one byte at a time, requires the declared complete inner
message count, verifies end-stream handling, and checks byte-exact retained
delivery. A test adapter may additionally replace the first data message and
verify the recomputed envelope length and clear compression flag.

The [capture manifest](captured-cases.tsv) has no cases. The Rust test
`committed_captured_response_fixture_interface` is explicitly ignored.
Only sanitized, exact upstream response DATA qualifies. Do not reconstruct
frames from decoded payloads. To add a case, supply the bytes and a manifest
row and remove the ignore attribute in the
[relay tests](../../crates/http-access-runtime/src/stream_response_relay/tests.rs).
Run the [response relay](../../docs/streaming.md#connect-and-grpc-responses)
tests from the repository root.

```sh
cargo test --locked -p http-access-runtime stream_response_relay
```
