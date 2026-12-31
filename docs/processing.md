# Processing and resource limits

[Documentation](README.md) · [Processor protocol](processors.md) · [Observation](observation.md)

An active hook gets one complete, unpublished unit. A passive observer cannot
hold up forwarding. Choose a profile by what is still safe to change.

| Profile | Decision unit | Publication starts at |
| --- | --- | --- |
| [HTTP request](http-units.md#requests) | Complete request | Upstream handoff |
| [Finite HTTP response](http-units.md#responses) | Response with held head | Downstream head publication |
| [Connect or gRPC](streaming.md) | Data message | Request DATA acceptance (earlier head acceptance for message-zero credentials) or first response envelope byte |
| [WebSocket](streaming.md#websocket-messages) | Text or binary message | First output frame byte |
| [Server-sent events](streaming.md#server-sent-events) | Logical event data | First reconstructed block byte |

A publication fence marks the point after which a decision cannot be rolled
back. Delivery can still fail. Keep source, effective view and delivery records
separate.

## Select a response mode

`ForwardingResponseProcessing` is the request-owned selector attached to
`StandaloneForwarding`. After WebSocket upgrade selection, Runtime chooses an
explicit matching Connect/gRPC processor, then explicit SSE, then finite HTTP.
An unselected response keeps the ordinary streaming path. Once a mode is
selected, malformed or ambiguous media/coding/framing and admission failure
resolve through that mode's compiled Continue, Deny, or Error action rather than
silently falling back.

`HttpResponseAdmission`, `StreamResponseAdmission` and `SseResponseAdmission`
have separate count limits. Use `from_budget` to share a `PayloadBudget` across
them. Passive observation can have an independent drop-only ceiling.

Selected Connect/gRPC and SSE responses use the concrete bounded
`ForwardingResponseBody` adapters and Runtime-owned downstream framing. Runtime
strips stale length, validator, digest, signature, and content-range fields
before committing an actively reconstructed stream. Exact transport
acknowledgements fence the first DATA byte and defer terminal success until the
last HTTP/1 trailer/end byte or HTTP/2 DATA/HEADERS end marker is flushed.
Ordinary traffic retains Hyper and h2's existing buffering behavior. Runtime
keeps relay cancellation independent from normal forwarding-source terminal
retirement while preserving downstream and linked-identity cancellation. It does
not parse application payloads.

Cancellation ownership follows queued response data and final markers through
the body and publication queues, then transfers to transport. Dropping the last
consumer owner resolves its completion waiter so request admission and passive
observation resources can be released. After transport handoff, the final write
acknowledgement for HTTP/1 or final flush acknowledgement for HTTP/2 determines
successful delivery. Transport failure before that point reports failure.

## Charge retained content

Completed request bodies can be transactionally replaced from bounded borrowed
fragments into one budget-charged allocation. The runtime checks declared
aggregate length, fragment work, allocation cost, and deadline throughout
copying. Failure preserves the prior request byte-for-byte. Runtime body bounds
distinguish the current source ceiling from the canonical transformation
ceiling. Deferred body budgets use a single-use activation capability after
resource-cursor selection, and exact replay projection includes source chunks,
preserved trailers, allocation metadata, and an optional canonical replacement.
Body sources report arrival progress separately from chunks. Polling and chunk
construction are cooperatively work-capped, while exact-length chunk-copy
transactions reserve once and roll back on drop or any failed step.

After metadata retains a finite HTTP unit,
`RuntimeRequest::promote_body_to_replayable` can narrow a fresh single-pass body
to bounded replay. It never polls the source or allocates bytes, preserves
deferred activation, storage accounting, capacity and deadlines, and rejects
previous polling, allocation history or a budget shared by another live body.
`body_retention` and `body_bounds` expose only the facts needed for this
conditional gate. Excluded requests retain single-pass forwarding without
creating a replay copy.

Active finite HTTP, Connect/gRPC, SSE and protected WebSocket processing also
charge retained payload capacities incrementally. `ProcessingPayload` carries
accepted content and its storage charge together across product hooks and
publication. Ownership admission precedes acceptance of a replacement. Once
accepted, capacity fallback cannot restore the previous unredacted revision.

Payload bindings explicitly select `CapacityAction::Error` or `Continue`,
independently of receiver failure and per-message oversize policy. Continue
skips unavailable screening with a callback and bounded forwarding workspace. It
does not waive hard transfer, framing, decoding or cancellation constraints.
Required-output bindings reject this bypass policy. Count and byte owners can be
shared across listener and policy generations without duplicating capacity.
Configured message/event limits and cumulative HTTP transfer limits remain
independent of each pool's concurrent capacity. These are operational payload
budgets, not estimates of total process memory.

## Native redaction

`http-access-redaction` prepares bounded expressions once, accepts external
literals only through anonymous non-cloneable zeroizing values during snapshot
activation, and binds compiled profiles through exact `RedactionRef` identity,
ID, and version checks. Every profile is compiled for one representation
contract (JSON string leaves under explicit bounds, whole text, fixed-length
protobuf or binary WebSocket substitution, or explicitly opaque binary). A
`NativeRedactionSet` maps each representation class to at most one such profile
with unmapped classes visible in the plan. Every matcher is evaluated against
original logical content, so inserted replacement bytes are never recursively
scanned. Products provide segmented body, exact temporary, exact output, and
RAII scratch implementations so every request allocation remains inside the
product's wire or capture pool. The shared engine owns no environment access,
product config, HTTP stack, codec, WebSocket negotiation, or artifact format.

Products map [processor sessions](processors.md) onto HTTP and WebSocket hooks.
The product applies its single native request-redaction pass before dispatching
an HTTP unit. For WebSocket, Runtime runs the configured profile once on the
original client message before the hook. An accepted replacement is trusted
final content and passes through unchanged.
