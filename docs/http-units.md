# Complete HTTP units

[Documentation](README.md) · [Processing limits](processing.md) · [Streaming](streaming.md)

## Requests

`http-access-runtime` can process ordinary HTTP requests as complete unpublished
units. A rule binds one `HttpUnitGate` (a product-supplied `HttpUnitHook` plus a
checked `HttpUnitBinding`). The runtime admits the complete entity under its
encoded, decoded, and aggregate storage bounds, normalizes it (an identity
entity is rebound without a second copy), and hands the hook an
`HttpRequestUnit` view at the request's actual revision with method, canonical
URL, HTTP version, selected headers, admitted trailers, representation, content
codings, integrity-bound facts, identity, and execution context. The hook
returns `Forward` (retain, restore or replace content with staged outputs),
`ForwardOriginal`, `Deny`, `Synthesize` (a complete checked response) or
`Error`. The binding's `on_failure`, `on_unsupported` and `on_oversize` actions
choose how to handle failures. `HttpUnitFailureAction::Continue` restores the
byte-exact original before normalization, discards processing outputs and drops
the candidate unit fence. `Deny` suppresses forwarding and `Error` fails closed.
Cancellation never fails open.

`HttpUnitDecision::Deny` carries `ProcessingDenialReason`. Completed explicit
rejection remains distinct from a technical failure whose configured action
suppresses forwarding. `StandaloneDispatch::deny` receives the same reason.
Normalization, coverage, size, and processing failures always carry `Failure`.
Products can therefore describe an actual pre-forward rejection without labeling
fail-closed technical errors or later stream failures as rejected content.

`Forward` with `HttpUnitContent::RestoreOriginal` restores the exact source
bytes, headers, and representation from before normalization while retaining
validated outputs and the publication fence. `ForwardOriginal` instead discards
all active outputs. `StandaloneExchange::processing_original_selected()`
distinguishes explicit source selection from output suppression, so callers can
observe the actual forwarded representation. Both successful content selections
retain rollback authority until processing admission is committed. Hooks may
roll back new staged output slots with `HttpUnitStagedOutputs::truncate` while
preserving previously accepted slots. Removed values are zeroized.

When normalization is enabled, a completely observed HTTP/1 request without body
framing reaches the hook as canonical empty content. Its original headers and
absent framing are preserved. Normalization does not add `Content-Length: 0`.

### Replacement and staged credentials

A replacement is a complete canonical-identity entity named against the unit's
basis revision. The runtime removes `Content-Encoding`, `Content-Length`,
`Transfer-Encoding`, and the `Trailer` declaration, rebuilds the length and
transfer framing for the final HTTP version (the `Trailer` declaration is
hop-by-hop, optional under RFC 9110, and not re-emitted), preserves the admitted
trailers (an HTTP/1.1 entity that carries them is reframed as chunked, an HTTP/2
entity keeps stream framing, and the prior plan's trailer policy is carried
over), and rebinds the forwarding plan to the final representation. Method,
destination, request target, identity, and context never change. An HTTP/1
origin transport cannot carry request trailers, so a unit that retains them
against such a plan is rejected at rebind, before the publication fence. A unit
whose actual body representation differs from the representation the binding was
compiled against fails closed with `HttpUnitError::RepresentationMismatch`. No
failure action applies. The superseded revision's bytes are zeroized when
released. The hook's `HttpUnitControl` carries a runtime-owned sticky
cancellation token that is cancelled on owner cancellation, the decision
deadline, or dropping the enclosing call while the hook is running. Cancellation
precedes dropping the hook future, so a hook can propagate it to detached
processor work. A normally returned unit hook keeps its token live. Entities
carrying digest or signature headers reject decoding and replacement unless the
binding's `IntegrityBoundEntityPolicy` explicitly allows mutation. Staged
outputs are opaque zeroizing values validated against configuration-declared
slots. A forwarded `StandaloneExchange` releases them only as a
`CredentialResolver`, only after the final plan validates and meets every slot's
transport requirement, and every other outcome discards them. The forwarding
executor does not consume `take_staged_outputs` itself. The runtime stages,
validates, and releases outputs. A product-owned forwarding boundary must
consume them and wire credential injection. Runtime's staged-output tests cover
release through `StandaloneExchange`, not end-to-end executor injection.

### Content decoding

Preserved content-coded entities are normalized by bounded entity decoders when
the pipeline enables them (`HttpEntityDecoders`). The `gzip`/`x-gzip` and
zlib-wrapped `deflate` use the pure-Rust `flate2` backend. `zstd` uses the
pinned Zstandard library through its safe Rust wrapper. Chained codings decode
in reverse order under the explicit decoded-size ceiling and request body
budget. Zstandard frame windows are capped at 8 MiB before decoding. The decoder
reserves a conservative 9 MiB workspace allowance independently of retained
decoded output. This is an operational allowance, not exact allocator or process
RSS accounting. A request whose remaining body budget cannot admit it fails
closed. Input and output processing use bounded work quanta with
cancellation/deadline checks, including skippable and concatenated Zstandard
frames. Empty encoded input, truncation, corrupt/trailing data, legacy-format
magic and over-window frames are rejected. Complete empty frames are valid.
Unknown, ambiguous, malformed, disabled and oversized codings remain typed
rejections. `br` remains recognized but unsupported. Decoding removes the
original content coding and normalizes framing before a replacement-capable hook
runs. Integrity-bound mutation policy remains enforced. A replacement grant over
a preserved content-coded representation without a decoder is a binding compile
error. This finite-entity support does not enable Zstandard for passive SSE or
other streaming transports.

### Request publication

Ordinary HTTP requests may attach one
`RuntimeRequest::attach_forwarding_publication_fence` callback before checked
dispatch, including unchanged single-pass requests with no HTTP unit gate.
Attachment neither polls nor retains body bytes and grants no forwarding
authority. The upstream transport handoff publishes the callback independently
of source completion. A request callback and an HTTP unit callback compose as a
bounded pair. Neither replaces the other. Rejected, expired, or dropped
unpublished attachments report `NotPublished`. CONNECT and upgrade requests use
their direction-specific unit mechanisms.

Each unit may bind one
[`PublicationFence`](../crates/http-access-runtime/src/publication_fence.rs).
The callback runs inline exactly once and must be bounded and nonblocking.

| Outcome | When reported | Provisional state |
| --- | --- | --- |
| `PublicationStarted` | Immediately at the first irreversible handoff. A later transfer failure does not change the report. | Commit |
| `PartialTransferFailure` | The transfer was already known to have failed when the fence crossed. | Commit |
| `NotPublished` | The handoff never occurred. | Abort |

## Responses

`HttpResponseProcessing` attaches a compiled gate, independent observation and a
publication fence to `StandaloneForwarding`. After receiving the upstream head,
`HttpResponseBinding::check_eligibility` runs before the gate takes the source.
For body-bearing responses, `action_for_eligibility` maps each exclusion to a
specific action.

| Condition | Action |
| --- | --- |
| Streaming media type, including `text/event-stream` | Always continue streaming |
| Declared length exceeds encoded limit | `on_oversize` |
| Ambiguous content type or invalid length | `on_failure` |
| Representation mismatch, unsupported coding or partial content | `on_unsupported` |

Only Continue bypasses the gate and streams the original. Deny and Error
suppress forwarding. For eligible responses, Runtime holds the head and reads
the bounded source through `ForwardingResponseBody`.

An eligible source is retained with independent encoded, decoded,
decoder-workspace, replacement, trailer, queued-downstream, pending-count, and
global active-byte bounds. One overall deadline and sticky cancellation token
cover source retention, bounded decoding, and the active `HttpResponseHook`
decision. Dropping a call while its hook is running cancels the hook's token
before dropping the hook future. A normally returned finite-response hook keeps
its token live. Message and SSE-event hook tokens instead end with their
invocation, including request-hook synthetic-response validation.

A canonical-identity binding with configured entity decoders admits supported
content-coded sources and normalizes them before the hook runs. Without
decoders, the representation must already match. Body-bearing status 206
responses and responses carrying `Content-Range` follow `on_unsupported` before
source transfer. Partial content cannot establish complete-unit coverage, and
arbitrary replacement cannot repair its byte-range contract. HEAD and
body-forbidden statuses remain eligible without entity content.

### Preserve the original

Configured fail-open remains byte exact after source ownership moves. On dynamic
oversize, admission overload, deadline, source/framing failure, or decoder/hook
failure before the head publishes, `HttpResponseOriginal` transfers the bounded
retained encoded prefix, any already-polled chunk or terminal fact, and the
remaining source to `HttpResponseSink::publish_original`. The ordinary response
head is unchanged, prefix bytes are neither recopied nor repolled, and the
remainder stays cancellation-aware and backpressured. If the complete original
entity and trailers were already retained, Runtime publishes that complete
original directly. Retain after decoded inspection likewise publishes the exact
original encoded entity, representation headers, and revision zero. Identity
header repair occurs only after replacement or synthesis is accepted. Deny,
Error, replacement, and synthesis keep their checked semantics, and no action
can roll back a head whose publication has begun. If the downstream exchange
disappears while the head is still held, Runtime cancels the source and hook and
promptly releases both finite and aggregate response admission.

### Replacement and synthesis

`HttpResponseUnit` exposes only response facts including upstream status and
checked headers, HTTP version, source-attempt identity, encoded and decoded
lengths, content type and codings, complete content and trailers,
integrity-bound state, and the current revision. A hook may retain or replace
the complete entity, deny it, synthesize a complete finite response, or return a
sanitized failure. `HttpResponseSynthesis` carries the protocol-neutral
`HttpUnitConnectionDisposition`. HTTP/1 synthesis normalizes `Close` to
`Connection: close` and HTTP/1.0 `KeepAlive` to `Connection: keep-alive` before
the held head is built. Serving also applies the disposition to request-ticket
reuse. HTTP/2 accepts only `KeepAlive`. A `Close` is an invalid decision because
one response must not close or reset a multiplexed connection.

Replacement supplies canonical identity content against the exact basis
revision. Runtime removes stale coding, length, digest, signature, ETag and
content-range fields. Retention keeps the original trailers. Replacement
preserves admitted trailers and synthesis provides its own. Runtime rebuilds the
length where appropriate and omits `Content-Length` for HTTP/1 messages with
trailers.

A HEAD request or an upstream status that forbids a body still permits
observation, denial or synthesis, but prevents entity replacement. A synthesized
body is allowed only if the request is not HEAD and the **selected** status
permits a body, even when the upstream status did not.

### Response publication

Provider-source observation is emitted while the original response is retained
and is never gated on processor work. Effective-response observation describes
the accepted revision, while view completion and downstream delivery remain
separate terminal facts. `HttpResponsePublication::first_head_byte` is called by
the response sink at its first downstream head write. The vendored HTTP/1 writer
acknowledges only after a successful nonzero socket write containing the head.
HTTP/2 acknowledges when h2 accepts the response HEADERS for the stream, its
downstream-observable multiplexing boundary. A failure before that point reports
`not_published`, and a partial head write or post-HEADERS stream cancellation is
an irreversible publication plus delivery failure.
