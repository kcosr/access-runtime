# Observation and completion

[Documentation](README.md) · [Processor protocol](processors.md) · [Processing limits](processing.md)

Observers use bounded, nonblocking admission. They can report loss but cannot
change authorization or forwarding.

## HTTP source and delivery

The HTTP runtime copies each neutral request-body chunk and each sanitized
response chunk to a best-effort `ForwardingObservation` while it is being
forwarded. Every record carries an `ObservationRecord` with a runtime-assigned
`SourceAttemptId` (zero for the downstream request stream, then one per upstream
response attempt) and one zero-based sequence shared by head, body chunks,
trailers, and completion within that attempt. Record callbacks return
`ObservationDelivery`. A dropped record taints the attempt's observation
integrity but never disables the observer, and the runtime makes exactly one
bounded terminal attempt per source attempt. Trailer values are deliberately
omitted from request observation. Only their validated field count is exposed.

Completion is split. `request_source_complete` and `response_source_complete`
report how the source ended (`complete`, `truncated`, `transport_failure`, or
`policy_cancelled`), the observation integrity, the last preceding sequence, and
the bounded dropped count. Response source completion is emitted as soon as the
upstream source is consumed, independently of downstream delivery.
`delivery_complete` separately reports whether the final selected response was
delivered, cancelled by the downstream, or failed. Provenance is
`Upstream(source attempt)` for a forwarded response, or `Local` for a runtime
failure response, a denial, or a synthesized response. The shared listener owns
local delivery completion, including actual delivered, failed, and cancelled
outcomes for its local responses and final response replacements. For direct and
managed executors, Runtime still emits `Upstream` delivery completions and a
`Local DownstreamCancelled` completion when execution returns
`ForwardingError::Cancelled`. Embedders report
`ForwardingDeliveryCompletion::local` through their own observation sink only
for local responses they actually deliver. They must not emit a second terminal
for the executor's cancellation result.

The shared listener retains one observation owner through preparation and final
service-level response replacement. Local failures report their actual
downstream delivery outcome. Cancellation before a response is ready closes an
already observed exchange. An untouched observation resource emits no fabricated
activity. Provisional exchange completion is deferred until response selection
resolves, while source records continue immediately. Direct and managed
executors do not enable this abandoned-preparation fallback.

For finite responses, the effective unit, its view completion, and its delivery
completion expose final selection provenance independently of the causal
upstream attempt. Retained or replaced upstream responses remain
`Upstream(attempt)`, while a processor-synthesized finite response is `Local`.
This lets a product project synthesized content as proxy-originated without
losing its source-attempt linkage.

The
[processor wire contract](../fixtures/access-processor-protocol/README.md#exchange-delivery-identity)
requires `source_attempt_id` for upstream delivery and preserves an accepted
attempt across local replacement. Omitting a required attempt fails decoding and
closes the observe session before any application rejection policy can run.

## Passive streams

`StreamResponseObservationProcessing` and `SseResponseObservationProcessing` are
passive-only alternatives that also compose with their matching active mode.
Runtime forwards the original body bytes through the ordinary response path and
offers a bounded detached copy to bounded logical framing. Admission loss, queue
saturation, malformed framing or coding, and oversize logical units only gap the
observation. They never gate, rewrite, or terminate the response. Source,
effective-view, and delivery terminals remain tied to the actual downstream
publication outcome.

WebSocket, Connect, and SSE passive attachments accept the same
`PassiveObservationAdmission` contract, allowing one aggregate count/byte
arbiter to bound observation across transports and directions. Detached Connect
request/response and SSE taps use bounded nonblocking burst queues. Capacity is
the encoded message or event limit divided by the source chunk bound, rounded up
and clamped to 16–256 items. Retained queue payloads and normalization buffers
acquire byte charges as needed. Terminal trailer storage is separately bounded.
Source chunks and trailers are checked before enqueue. Queue overflow, oversized
input, or failed admission produces an explicit observation gap while forwarding
continues. Queue item counts remain bounded even for empty source chunks.

Passive logical observation stays attached when active SSE/Connect processing
continues without screening, including supported gzip SSE. A setup that rejects
or is abandoned closes its selected logical source once, before any source
record if necessary. Completion reports actual loss counts. Zero attempted
records do not create an artificial observation gap. An embedder-supplied active
SSE/Connect observer follows the active processing chain. Continue fallback
closes that chain with `PolicyCancelled`, even though forwarding and the
independent passive observer continue normally.

### Cancellation

Passive request observers follow their exchange's cancellation. Passive
stream-response and SSE observers follow their response's cancellation, which
includes downstream abandonment and linked identity retirement. Cancellation
interrupts blocked feed, publication, and terminal-notification waits and
releases observer capacity. Ready buffered observations, including decoding of
messages already received, may finish. A cancelled feed wait closes the feed. An
item fed afterwards is refused and counted as dropped. An interrupted
publication wait reports the state the publication had reached, so a response
message or event whose first byte was recorded as written is a failed delivery
with its publication fence committed. In a narrow race at cancellation, one
whose first byte has only just reached the transport can still be reported as
not published. Passive stream-response and SSE pumps also observe response
cancellation while waiting for downstream hand-off and end delivery.

## Passive SSE

Passive SSE observation selects HTTP content coding from the upstream headers
and normalizes identity or gzip bytes before SSE framing. Only blocks containing
a `data` field produce logical events. Blank, comment-only, and metadata-only
blocks consume their publication byte ranges without advancing event sequences,
producing view completions, or incrementing published-event and drop counts. An
empty `data:` value still produces an event. Gzip supports multiple members,
bounded optional headers and decoder state, and decoded staging capped at one
event ceiling plus one source-chunk ceiling per encoded chunk. It checks member
checksums and finalization. A corrupt or truncated tail gaps the terminal
although earlier events may already have been observed. Unknown or stacked
codings also gap observation. Compressed forwarding bytes and headers remain
unchanged. Decoded event publication conservatively includes encoded header
chunks that produced no output, and queued storage/decoder state is destroyed
before its admission lease is released. Pending publication metadata is
separately admitted and bounded to the same 16–256 fragment count per event.
Identical decoded publication ranges coalesce. Exceeding that bound produces an
observation gap rather than retaining unbounded fragment metadata.

### Admission and memory

Passive SSE admission separates stream slots from an operational byte budget.
Each attached stream reserves a conservative bookkeeping allowance of 64 KiB
plus 16 KiB per bounded queue slot (16–256 slots), plus any fixed gzip
workspace. This covers task/channel, publication, contribution, and buffer-owner
overhead without depending on allocator or Tokio internal layouts. The allowance
remains live until both tap and worker owners are gone, including publication
waits.

Queue copies, parser capacities, field strings, comment-vector storage, and
decoded gzip output charge their retained buffer capacities before allocation.
Growth charges old and new capacities during their overlap. The semantic event
maximum is a separate hard limit, not an upfront payload reservation. This
budget controls observation resource use. It is not byte-exact process RSS
accounting. Products should leave operational headroom for the allocator and
other process activity. Admission and growth failures stop only observation,
report a strict gap, and do not block or modify forwarding. Products may attach
content-free, concurrent capacity snapshots to actual slot, byte, or allocator
failures.

## HTTP/1 client disconnects during forwarding

Once ordinary forwarding starts and the full HTTP/1 request has been framed, the
listener keeps reading for a downstream transport failure while waiting for the
response. A reset or a TLS read error, including an unexpected EOF without
`close_notify`, aborts the pending exchange. If the forwarding owner still holds
the terminal lifecycle, it reports `Cancelled` without selecting a local HTTP
response. An orderly TCP write shutdown or TLS `close_notify` allows the peer to
keep reading the reply. Existing response deadlines apply.

The listener checks at most one byte of HTTP input ahead. A TLS reader can
process a complete record. Input for the next request stays private until normal
validation resumes. Queued bytes or incomplete request bodies can delay
detection. The check excludes local-only requests, CONNECT, protocol upgrades
and HTTP/2.

An embedder can attach a nonblocking, single-use diagnostic with
`StandaloneForwarding::with_http1_peer_eof_observer`. It reports the phase of an
orderly peer EOF while awaiting a response or delivering its active forwarded
body. Idle closes, internal shutdown, local failure and synthetic reply bodies,
and read errors are silent. Failure handling is independent of this observer.

## Forwarding terminal lifecycle observation

`http-access-runtime` exposes a separate synchronous, product-neutral terminal
lifecycle observer for forwarded HTTP exchanges and committed upgrades. Its
typed reports preserve the exact sanitized timeout or terminal cause and a
monotonic age at the winning transition. The move-only authority transfers from
HTTP to upgrade ownership at commitment, while the asynchronous forwarding
terminal remains responsible for cleanup and durable product work. Observers
must be bounded, nonblocking, and non-panicking. Products own log severity,
formatting, and request correlation.
