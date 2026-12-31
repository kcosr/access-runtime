# Request-stream relay vectors

These product-neutral vectors exercise the five-byte client/request envelope
boundary. Fields are framing profile, negotiated message coding, complete wire
envelope in hexadecimal, and either the decoded payload in hexadecimal or a
sanitized error token. Connect response end-stream flags are deliberately
invalid in this request-only corpus.

See [request processing](../../docs/streaming.md#connect-and-grpc-requests).
Run the relay tests from the repository root.

```sh
cargo test --locked -p http-access-runtime stream_request_relay
```
