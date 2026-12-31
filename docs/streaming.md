# Streaming messages and events

[Documentation](README.md) · [Processing limits](processing.md) · [Passive observation](observation.md#passive-streams)

## Connect and gRPC requests

Use the [request vectors](../fixtures/stream-request-relay/README.md) to check
five-byte client envelope framing.

Before finite HTTP processing polls a body, an HTTP/2 request whose selected
Connect/gRPC profile matches its streaming media type is resolved through the
step's `on_unsupported` action. This prevents an accidentally selected finite
body processor from waiting for a long-lived duplex request to end. HTTP/1 and
nonmatching ordinary HTTP media types retain finite processing unchanged.

`StreamRequestProcessing` is the single-use activation for an explicitly
selected Connect or gRPC request stream. A product selects the generic profile,
hook, bounds, admission pool, sequencing, and optional observation, then pins
the attachment to `StandaloneForwarding`. Runtime revalidates the sanitized HTTP
and message-coding headers and rejects a mismatched attachment. Selected traffic
never falls back to ordinary body forwarding. Unselected traffic keeps the
ordinary streaming behavior.

The first complete envelope is retained while its hook runs and the upstream
request head remains held. A continuation may retain or replace the message and
carries an optional operation publication fence. Message zero may also return a
complete plan-bound credential program. Runtime applies those credentials and
revalidates the exact final header projection before exposing the head. When
credentials and finalization are combined, the fence crosses at that earliest
origin-visible head boundary. Credential preparation failure drops the fence as
not published and is classified as a local credential failure rather than an
origin failure. A message-zero decision may instead return a checked finite HTTP
synthesis while no upstream head has crossed. A directly embedded relay obtains
the same request-bound validation through
`RuntimeRequest::stream_request_synthetic_authority`. A direct adapter must pair
that authority with the exact still-unread request body. Once a prior message
has published, deny aborts the established upstream stream. Invalid synthesis
follows the binding's configured failure action. On replacement, Runtime clears
message compression, recomputes the five-byte envelope, and never interprets
application payloads.

### Backpressure and delivery

Concrete activation is HTTP/2-only. Hyper/h2 DATA acceptance is the irreversible
per-message publication boundary. HTTP/1 would require its own actual
socket-write acknowledgement and therefore fails attachment rather than
weakening the fence. The one-frame body channel and retained segment apply
one-message backpressure. Validated HTTP/2 trailers are preserved before
END_STREAM, and a selected stream removes `Content-Length` because replacement
can change the aggregate length. HTTP/2 DATA and END_STREAM remain the canonical
framing. Each message and the final trailers/END_STREAM complete only after
successful transport flush and frame reclaim. Reset, cancellation, and I/O
failure fail the request instead of treating body-buffer release as delivery.
Provider response-head delivery remains concurrent with the detached client
relay. A message-zero synthesis retains its forwarding terminal through local
response conversion and completes it only at downstream response completion.
Conversion failure and abandonment instead report failure or cancellation. Local
screening, capacity, cancellation, and downstream request-body failures do not
penalize passive origin health. Transport publication failures still do.

`StreamRequestObservationProcessing` is the separate passive-only attachment. It
uses an independent drop-only count/byte pool and a bounded detached DATA tap,
while the original HTTP/2 head, body chunks, and trailers follow the ordinary
byte-preserving path without a hook, decision, hold, header rewrite, or
parser-derived failure. Runtime reassembles and decodes complete logical
messages only for observation. A header/coding mismatch, malformed or oversized
envelope, allocation failure, or saturated tap permanently gaps the observation
and stops semantic parsing. Later bytes are never guessed as a new length
prefix. Source and revision-zero effective records receive distinct completion
facts tied to the actual contributing DATA publication markers.

## Connect and gRPC responses

`http-access-runtime` provides a separate active server-direction relay for a
Connect or gRPC response whose HTTP head is already committed. It derives
identity/gzip message coding from the checked response headers, rejects HTTP
entity coding, incrementally reassembles five-byte envelopes across arbitrary
DATA splits, and takes a nonblocking operation-count permit before screening.
Retained reassembly, source, decoded and replacement buffers acquire byte
charges as they grow and release them when discarded. Product-supplied shared
payload owners can cover finite, framed and SSE response processing together.
The relay never parses application payloads.

Each complete data envelope becomes one `StreamResponseMessage` and is held
unpublished while the product hook executes its ordered response chain. The hook
may retain, deny, or return one complete replacement against the presented
revision when its binding grants replacement. A changed message is emitted as
one identity-coded envelope with a clear compression bit and a recomputed
length. Source DATA is not polled while a decision or downstream write is
pending, preserving message order and letting the HTTP/2 adapter couple reads to
its flow-control capacity. Cancellation is sticky and a denial or fail-closed
error invokes the sink's profile-valid method for terminating a committed
stream. It cannot synthesize another HTTP response.

The sink receives a single-use `StreamResponseEnvelopePublication` token and
must mark the first successfully written envelope byte. The active operation's
`PublicationFence` therefore reports `not_published` for cancellation or failure
before byte one and `publication_started` for a later delivery failure.
Provider-source messages, effective-response messages, per-unit view completion,
upstream source completion, and downstream delivery completion remain separate
records. Connect end-stream envelopes are validated, observed, and relayed as
terminal framing facts without entering the active hook. gRPC rejects that flag.
Checked HTTP trailers are bounded, observed, and retained after all data
envelopes.

See the
[response vectors and capture format](../fixtures/stream-response-relay/README.md).
The capture test is explicitly ignored while there are no sanitized response
cases.

## WebSocket messages

`UpgradeMessageProcessingInput` binds client and server directions
independently. Each optional `UpgradeMessageDirectionProcessing` owns its own
checked binding and hook, so a request-side timeout, replacement grant, failure
action, or observer never becomes response authority implicitly. A configured
direction receives one complete data message after fragment reassembly,
unmasking, bounded no-context-takeover decompression, and text UTF-8 validation.
Client messages additionally run the configured native redaction pass. Runtime
does not apply that request policy to server bytes or parse application/vendor
payloads.

The common `UpgradeMessageHook::process` returns `Continue` with a retained or
complete replacement revision, `Deny`, `Synthesize`, or a sanitized `Error`.
Replacement retains direction and text/binary class, names the exact presented
basis revision, fits that direction's independent grant and the decoded message
ceiling, and is emitted as a valid uncompressed FIN message. Synthesis is
client-only. Returning it for a server message is an invalid result resolved
through the server binding. A server denial occurs after the HTTP 101 response
is already committed, so it cannot synthesize HTTP. Runtime suppresses the
unpublished message, writes the policy close (normally 1008) to both WebSocket
peers, and terminates the relay.

### Control frames and delivery

Control frames stay live in either direction while a data-message decision is
held. At most one bounded successor message is read ahead. Later data stays
parked, preserving per-direction publication order and backpressure. Before an
accepted message is published, `try_observe_effective` receives the final
uncompressed revision. Its callback and the continuation callback share the
per-message fence and report `publication_started` only on the first successful
output frame byte. The separate nonblocking `delivery_complete` callback runs
once after full frame flush or failed publication and reports direction, source
sequence, final revision, first-byte publication state, and sanitized
delivered/failed outcome. Source, effective, publication, and delivery records
therefore remain distinct. An unbound server direction preserves its validated
source representation under the established wire-profile ceiling (or the
admitted transport-safety ceiling when no wire profile exists). With a
response-only binding and no native request profile, the unbound client
direction relays the original masked frames byte-for-byte, including
fragmentation and negotiated compression, without applying response-processing
ceilings. Client-native redaction remains active when a request wire profile is
configured. Synthetic server messages remain tied to their producing client
sequence and writer-assigned delivery order. Relay teardown cancels an active
hook, and dropping a direction after its first output byte reports exactly one
failed delivery while committing the crossed publication fence.

The bound server hook also receives one drop-safe, stream-wide `source_complete`
terminal after its last source observation. Normal upstream close is `Complete`,
a configured message bound is `Truncated`, policy, cancellation, or downstream
abandonment is `PolicyCancelled`, and upstream transport, deadline, or WebSocket
framing failure is `TransportFailure`. This is independent of every message's
effective-view and delivery terminal.

### Capture and passive observation

Passive `UpgradeCaptureFactory` adapters receive encoded, unmasked WebSocket
fragments without changing the negotiated extension headers or forwarded wire
bytes. Capture accepts the supported permessage-deflate negotiation subset with
context takeover and exposes direction-specific window/context facts and a
zero-based message-start sequence. The product owns bounded decoding and
artifact redaction. Capture admission gaps, malformed framing, incomplete
messages, or omitted compressed bodies must invalidate a product's takeover
dictionary. Capture must not publish content decoded from missing state.
Uncompressed messages do not reset a negotiated dictionary. Unsupported
extension/window combinations remain unavailable to capture while passive
forwarding continues. Active message processing and native wire redaction still
require both no-context-takeover parameters. Passive semantic observation
reports `UnsupportedCoding` for compressed takeover messages instead of applying
its independent-message decoder.

`UpgradeMessageObservation` is an optional, independently admitted passive
attachment for either WebSocket direction and can coexist with native redaction
and active processing. A source observer sees normalized pre-processing content.
An effective observer sees only the final accepted revision. Observer refusal,
normalization exhaustion, and malformed input produce integrity gaps without
waiting, deciding, rewriting, or closing traffic. Effective view completion
separately records whether publication never began, began successfully, or began
and then failed. The checked `UpgradeMessageObservations` bundle accepts
separate source and effective observers per direction, with independent
admission and integrity.

WebSocket passive observations bind separate source and effective slots in each
traffic direction. Each slot pins its own observer, epoch, normalization limit,
and passive admission pool. A gap or capacity refusal in one view cannot disable
the other. Active processing lends the original normalized bytes to source
observers and the final selected revision to effective observers. Only effective
views receive publication completion, using the transport handoff. Without
active processing, each direction retains at most two independently charged
normalization buffers, one per configured view. No observation gains replacement
authority or changes the active compression policy.

## Server-sent events

`SseResponseRelay` incrementally decodes an explicitly selected server SSE
response into complete bounded events across arbitrary body chunks. The runtime
implements the UTF-8 BOM and strict UTF-8 rules, CR/LF/CRLF line termination,
comments and the `data`, `event`, `id`, and decimal `retry` fields, plus
independent source-chunk, line, event, relay-count, and global active-byte
bounds. It never polls the upstream source for another chunk while a complete
event is held for a decision or downstream publication. A valid but unterminated
final event is discarded at EOF and reported in source completion. Malformed
trailing UTF-8 is a source failure. `SseForwardingResponseSource` is the
concrete adapter for a selected ordinary `ForwardingResponseBody`. It copies
only within the selected chunk ceiling, feeds data EOF through the decoder, and
drains sanitized response trailers into the SSE sink's finalization call. When
the compiled product plan does not select SSE, the adapter is not constructed
and the original response body retains its ordinary streaming path.

Each dispatchable event is exposed to `SseResponseHook` as the server logical
unit corresponding to `stream.message.server` and `FramingProfile::Sse`.
Processors receive the SSE-joined logical `data` at revision zero and may retain
it, replace only that data against its basis revision and explicit byte grant,
deny, or return a sanitized error. Runtime retains ownership of comments,
`event`, `id`, `retry`, line serialization, and final blank-line framing.
Accepted replacement data must be UTF-8 and fit both reconstructed line and
event bounds. An event may be only part of an application output. Runtime does
not parse vendor payloads or aggregate semantics across events.

### Sequence and delivery

SSE source events carry the real upstream `SourceAttemptId` and allocate from an
`SseResponseSequence` positioned after the response-head record. Source
completion allocates the next sequence from that same attempt-local space and
names the last preceding event, so consumers can emit a contiguous terminal
without reconstructing Runtime order. The hook result is resolved before the
matching effective callback, both use the same source sequence, and view
completion repeats that sequence even when no effective record was emitted. An
exchange-scoped observer can therefore retain a bounded opaque operation
correlation before returning the hook result, read it for effective observation,
and remove it at view completion. Runtime does not interpret or globally index
that consumer-owned correlation.

The sink receives a per-block publication marker and marks the exact first
successfully written reconstructed byte. Active-operation and effective-view
fences are joined at that marker, so denial or cancellation before it is
`not_published`, while a later failure is an irreversible delivery failure and
cannot trigger a second event decision. Source-event, effective-event,
effective-view completion, source completion, and downstream delivery completion
remain distinct observations. A held event applies backpressure.

Failures follow the compiled action. Continue can retain the current event on a
hook failure or pass through the retained source prefix and remainder on
eligible framing failures. A capacity bypass can skip one event and retry
admission on the next. A denial after the response has started terminates the
stream. It cannot synthesize a new HTTP response.

See [passive SSE decoding](observation.md#passive-sse) for gzip and
observation-only limits.
