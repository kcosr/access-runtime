# Access Runtime Hyper Patch

This directory starts from the exact crates.io Hyper 1.10.1 archive with
SHA-256
`55281c53a1894c864990125767da440a4e630446785086f52523b20033b74498`.
The upstream MIT license is retained unchanged.

Access Runtime carries exactly seven private transport behavior groups:

1. `src/proto/h1/role.rs` preserves a legal representation
   `Content-Length` on a bodyless `304 Not Modified` response while retaining
   a zero-length encoder and the upstream body/content-length classifications.
2. `src/proto/h2/server.rs` sends `RST_STREAM(CANCEL)` when an unfinished
   server stream future is dropped. A pinned `finished` bit starts false and
   is set before a ready future is dropped, so completed streams retain
   upstream behavior.
3. `src/proto/h2/server.rs` passes a valid declared response
   `Content-Length` into `src/proto/h2/mod.rs`, where the response pipe tracks
   the bytes polled from the producer. Once the declared length is exhausted,
   the pipe waits for positive stream capacity before polling EOF or trailers.
   Its one-byte capacity probe is released before polling the producer, so a
   pending body never retains speculative connection capacity. Length
   overshoot disables this gate, and client request bodies retain upstream
   behavior.
4. HTTP/1 response trailers are ingested and published as validated raw field
   lines without grouping away global duplicate-field order. The client
   builder supplies exact count and retained-allocation authorities. Parsing
   uses fallible exact reservation, charges raw-line capacity plus outer
   `Vec<Vec<u8>>` capacity, and rejects before retaining an over-limit field or
   byte. Ordered egress validates syntax and forbidden fields and publishes
   the original line allocations through a scatter `Buf` without flattening.
   This private ordered path does not require a predeclared `Trailer` field
   list; empty and non-chunked publication complete the body normally.
5. A busy HTTP/1 server connection configured for graceful request
   half-closes continues polling the transport read side while it writes the
   response. Clean EOF closes only the read half and preserves the response;
   a read error closes both halves so the unfinished response body is dropped
   and its producer can observe cancellation.
6. A doc-hidden Runtime-owned response publication extension is removed before
   transport publication. HTTP/1 queues its callback at the exact head boundary
   and invokes it only after the first successful nonzero socket write reaches
   that boundary, including partial-head writes. HTTP/2 invokes it when the h2
   send stream accepts response HEADERS, the downstream-observable multiplexing
   boundary. Responses without the extension retain upstream behavior.
7. A second doc-hidden, direction-neutral body-publication extension supplies
   acknowledgements for selected DATA segments and the terminal trailers or
   end-of-stream frame. HTTP/1 forces only marked bodies onto queue writes:
   DATA `Buf::advance` and terminal byte-boundary tracking therefore reflect
   successful socket writes rather than flattening. Terminal arming does not
   invoke the first-byte callback; the independent head extension remains the
   only HTTP/1 publication fence. When a response is head-only, `write_head`
   arms its terminal acknowledgement because Hyper will not poll the body;
   completion remains fenced to successfully written queued head bytes. HTTP/2
   attaches DATA and
   terminal acknowledgements to h2's scoped marked-send APIs: acceptance is
   the irreversible h2 scheduling fence, while completion waits for the
   applicable codec flush. Ordinary bodies retain Hyper's upstream buffering
   strategy.

The ordered-trailer behavior is owned only by:

- `src/body/mod.rs`: doc-hidden ordered types, validation, and
  `Http1OrderedBody`;
- `src/body/incoming.rs`: the HTTP/1 ordered carrier plus data-only and
  ordered-trailer polling. Ordinary `Body::poll_frame` still exposes semantic
  `HeaderMap` trailers, and HTTP/2 moves its decoded map directly;
- `src/client/conn/http1.rs`: `max_response_trailer_headers(usize)` and
  `max_response_trailer_bytes(usize)`;
- `src/proto/h1/decode.rs`: raw parsing and exact allocation authority;
- `src/proto/h1/conn.rs`: authority threading and internal ordered frames;
- `src/proto/h1/dispatch.rs`: ordered ingress delivery and ordered response
  extension polling after ordinary frames end;
- `src/proto/h1/encode.rs`: validated scatter publication; and
- `src/server/conn/http1.rs`: the HTTP/1 response-body extension bounds.

Together with `src/proto/h1/role.rs`, `src/proto/h1/io.rs`,
`src/proto/h2/client.rs`, `src/proto/h2/mod.rs`, and
`src/proto/h2/server.rs`, these are the only thirteen Rust files that may
differ from the exact archive. `ACCESS_RUNTIME_PATCH.md` is the only additional
non-upstream file.

Hyper 1.10.1 already exposes
`hyper::client::conn::http2::Builder::max_header_list_size(u32)` and threads it
to h2 before response-header decode. Access Runtime uses that upstream API
directly. No local patch is retained in `src/client/conn/http2.rs` or
`src/server/conn/http2.rs`.
