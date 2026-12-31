# Unified processor protocol

[Documentation](README.md) · [Semantic fixtures](../fixtures/access-processor-protocol/README.md) · [Receiver metrics](receiver-metrics.md)

## Choose an operation

The protocol defines two operations.

`content.process` performs every synchronous active decision on one unpublished
complete logical unit (or an explicitly granted metadata-only access context)
and returns `effects` (continue, terminal allow, deny, complete-unit
replacement, typed outputs, synthesis, and `prepared` provisional state) or a
bounded `failure`.

`traffic.observe` consumes request, response, message, and terminal lifecycle
records without gating publication and answers only `processed`,
`rejected_retryable`, or `rejected_permanent`.

The hello grants authority per binding. Replacement targets and representations,
output slots, synthetic kinds, `allow_terminal`, `metadata_only_unit`, and
`finalization` are independent grants that the caller narrows per invocation and
validates on every result. HTTP synthesis preserves the processor-selected
keep-alive or close choice in `HttpUnitSyntheticResponse` through the shared
request pipeline and into the product's `StandaloneDispatch::synthesize`
boundary. Synthetic response bodies are canonical identity, so processors cannot
supply `Content-Encoding` or runtime-owned connection and framing headers.

Framed stdio for a managed child process and persistent Unix domain sockets for
an independently managed service use byte-identical semantic JSON. Small
request-only authorizers may instead use the strict
[`processor_jsonl_v1` projection](#json-lines-stdio).

## Framing

Choose [`access-rpc-framing`](../crates/access-rpc-framing/src/lib.rs) for an
independent one-request/one-response protocol. The application supplies four
magic bytes, version, body limits and parser for its 10-byte header and bounded
body. It owns the endpoint, peer and retry policies. See
[single-exchange vectors](../fixtures/access-rpc-framing/vectors.json).

For persistent processor sessions use
[`access-rpc-session`](../crates/access-rpc-session/src/lib.rs). Its 24-byte
framing v2 header contains `ARPS`, version, kind, lane (`authorize` or
`observe`), zero flags, correlation and exact metadata and attachment lengths,
in that order. Integers use big-endian encoding. JSON metadata precedes raw
attachments. Only `invoke` and `result` can have attachments. `ping` and `pong`
have empty bodies.

Other control messages include `hello`, `hello_ack`, `cancel`, `shutdown`,
`finalize`, `finalize_ack`, `shutdown_ack` and `protocol_error`. Readers
validate the header first and obtain a count-and-bytes admission permit for the
exact projected body before allocating anything. The permit lives with the
decoded frame. The correlation registry budgets `finalize` separately from
`invoke`, ignores and counts late replies for retired or cancelled correlations,
and treats reuse, never-issued, or wrong-family correlations as fatal.
Byte-exact golden vectors and an independent Python reference decoder live under
[session fixtures](../fixtures/access-rpc-session/).

## Semantic protocol v2

[`access-processor-protocol`](../crates/access-processor-protocol/src/lib.rs)
decodes closed metadata objects. It rejects duplicate and unknown fields,
explicit nulls for omitted options, unknown discriminants and out-of-bound
identifiers, codes, lists or integers.

- Negotiate exact payload profiles and canonical selected headers. Derive
  required features from binding grants and echo them exactly. Reduced
  limits must still cover every accepted binding. Reconnects reproduce
  the activated contract.
- The invocation carries checked identity, execution context, peer,
  destination, revision and provenance. Its `kind` selects HTTP heads,
  bodies, trailers or units, logical stream messages including end-stream
  envelopes, or source, view and delivery completions.
- Validate each invocation against the negotiated session. Check the
  `outcome` of each result against its pending invocation, including
  identity, basis revision, binding and invocation authority, synthesis
  stage, `prepared` presence and coverage. Attachment descriptors account
  for the exact raw region. Sensitive storage is zeroized.
- Exact bindings require their negotiated content profile. Scoped bindings
  forbid an input profile and use the accepted parser selected by the
  result. HTTP header and trailer projections stay within selected names.
  Unknown reason codes map to `other`.

Non-Rust implementations must pass the
[semantic corpus](../fixtures/access-processor-protocol/README.md) including its
cross-message checks. It supplies schemas, valid and invalid vectors, expected
error classes, framing vectors, TypeScript declarations and a structural
reference checker.

Product adapters construct the same checked envelope directly with
`Invocation::new(InvocationInput)`. The fixed private wire tag is never an
adapter concern. Finite response and server-message adapters can additionally
use `HttpResponsePayload::unpublished` and
`LogicalMessagePayload::unpublished_server_data`. Effective server-stream
observers use the direction-specific `stream.view_complete.client` or
`stream.view_complete.server` event and matching
`StreamViewCompletePayload::{client,server}` constructor. The checked completion
links the source attempt and source sequence to the projection stream, framing
profile, final revision, observation integrity, and profile-accurate publication
outcome. These checked constructors preserve the common protocol vocabulary
without introducing product or transport-library types.

### Audit enforcement

Active bindings default to `enforce`. An `audit` binding requires the
`audit_enforcement` feature, exact acknowledgement and explicit
`ReceiverConfig::with_audit_enforcement_support(true)`. Validate the entire
decision before suppressing enforcement. Audit still requires failure handling,
accounting and finalization. Prepare state for audit denials that may proceed.
See
[active enforcement](../fixtures/access-processor-protocol/README.md#active-enforcement).

## Receiver scopes

Active bindings explicitly select `unprofiled` metadata, an `exact` parser, or a
`receiver_scope`. Scoped offers bind one metadata classifier to explicit HTTP
request, finite response or client-message targets and bounded transport grants.
The receiver returns immutable accepted parser manifests, a policy generation, a
classification byte ceiling, and an explicit unknown policy (default deny).
Negotiation rejects missing contracts, partially accepted scopes, transport or
header widening, and changed contracts on reconnect. Semantic v1 and the active
`payload_profile` field are rejected. Observation bindings retain optional
`payload_profile`.

Each invocation carries the scope and policy generation. Client messages and
finite `http.response.unit` invocations require selected original request facts
in `connection_context`. Classify each unit independently. For
`response_head_uncommitted`, check parser-required headers on the response
itself. Streaming responses are outside scope.

A held stream head cannot exempt descendants. Only `needs_content` or admitted
unknown-deny is valid there. Supported content requires an admitted exact parser
and coverage. Continuing or replacing needs complete coverage. Positive
outside-scope decisions and explicit unknown continuation carry no coverage or
effects. Parser selection never grants replacement, outputs, synthesis,
finalization, or terminal-allow authority.

Classification, parser input/output, session, and caller grants all remain
independent bounds. One parser profile can admit multiple distinct transport
tuples. Selection matches event, representation, framing, message type and
actual message coding. Decoded logical content retains its truthful framing
coding facts, and a different candidate cannot lend it a larger byte limit.

The SDK admits receiver contracts through
`SessionAdmission::with_scope_contracts` and pins them in
`InvocationContext::scope_contract`. The narrow
`InvocationContext::applicability_scope` accessor also exposes the admitted
caller scope topology without exposing the whole session. The free functions
`supported`, `outside_scope`, `needs_content` and `unknown` validate the current
pending invocation, phase, coverage, and negotiated unknown policy before
constructing a result. Vendor recognition and exclusion policy belong to
receivers, not these shared mechanics.

[Replay promotion](processing.md#charge-retained-content) lets an admitted HTTP
request retain a fresh body only when classification calls for content.

## Rust SDK

Both roles use caller-owned `AsyncRead + AsyncWrite` streams. `pool_limits`
requires `metadata_bytes + attachment_bytes_total` to fit within
`in_flight_bytes`, which must fit in a `u32`.

### Receiver

Run `serve` with a `ProcessorHandler`. Use `SessionAdmission` to select bindings
and reduce limits. Share a `FamilyRegistry` through
`ReceiverConfig::with_family_registry` to enforce family contracts across
physical sessions. Configure [metrics](receiver-metrics.md) separately.

Dispatch is concurrent within negotiated `in_flight` and `in_flight_bytes`
limits. Admission never waits. At capacity, active calls receive a retryable
`failure` and observations receive `rejected_retryable`. Both use the code
`receiver_overloaded`. The receiver discards attachment bytes without allocating
them so control frames can still progress.

Transfer the first owned `Zeroizing<Vec<u8>>` into
`ActiveOutput::with_sensitive_attachment` to avoid a second sensitive
allocation. Further attachments retain the protocol's concatenated layout and
zeroizing ownership.

`cancel` retires the correlation and signals the handler. A never-issued
correlation or a finalization is fatal. A racing cancel after a result retired
the correlation is ignored. Bound durable work with `enter_durable_section` and
`max_durable_section_ms`. Detached sections retain permits. Operation-keyed
`on_finalize` uses the separate `finalize_in_flight` budget. A durable outcome
is acknowledged. A retryable outcome releases admission without sending
`finalize_ack`.

### Caller

`connect` validates the acknowledgement and returns a `CallerSession`.
`CallerConfig::new` requires all bindings by default. Use
`with_required_bindings` to choose a subset, `with_activated` for reconnects and
`with_liveness` for periodic probes. Reserve count first, encode bounded
metadata, then reserve exact bytes before copying. Validate results and
observation acknowledgements against the pending invocation and negotiated
limits.

Deadlines cancel pending work. Dropping a call retires its correlation before
queuing cancellation. `CallerSession::finalize` makes one attempt. After a
timeout the application retries the same operation idempotently with a fresh
correlation. Observation is nonblocking, with gap tracking and reserved terminal
capacity. Counters report late replies, gaps, forced closure and finalization
state.

`CallerSession::is_closing()` observes the atomic admission-closure flag without
taking the outcome notification lock. It becomes true when local close, graceful
shutdown or session failure starts closing admission, which can precede final
outcome publication. Monitoring should use this bounded read when it needs
admission availability. It does not replace `outcome()` or `ended()` for the
terminal result and does not reserve a subsequent operation.

### Ordering and shutdown

Each negotiated binding subscription has independent sequences. Source keys
include binding, exchange, source attempt, and direction. Projection keys
include binding, exchange, and observation stream. Completion or a local
omission taints only that subscription. The receiver processes observations in
order within each key. Different keys can run concurrently. Keys respect binding
boundaries and keep source and projection namespaces distinct. A blocked raw
subscription cannot stall a sibling logical subscription. Real source identities
remain shared across subscriptions. They are never rewritten to avoid ordering
collisions.

A stream-view completion links to its source attempt but orders on the
projection stream. Each role uses one bounded writer task to keep the reader and
timers live under backpressure. Each successful write resets the progress
timeout. Flush has its own timeout. A stalled writer closes the session. Drain
and cancel shutdown report counts only. Any exit, including failed writes or
dropped session futures, cancels in-flight handlers and retires correlations.

Protocol violations return bounded `protocol_error` codes. SDK diagnostics
exclude payloads, replacements, outputs, header values, identities and raw
parser text. Debug projections use identifiers, discriminants, lengths and
counts.

## JSON-lines stdio

The public `access_processor_protocol::jsonl` module owns `processor_jsonl_v1`.
A caller writes one strict `hello` line with the semantic version and exact
metadata, decoded-content, replacement, and derived escaped line ceilings. The
child answers one exact `ready` line. The persistent child then handles exactly
one invocation at a time. Requests retain the common `operation_id`, event,
stage, rule, checked identity/context, current revision, payload, and
allowed-effect names while omitting caller-owned topology and raw attachment
descriptors. The admitted events are metadata-only `access.request.context` and
complete canonical UTF-8 `http.request.unit`. The latter substitutes inline
`content.text` for the common content attachment. Results retain the common
`effects`/`failure`, flow, basis revision, coverage, reason, and replacement
names, substituting inline replacement text. Outputs, synthesis, finalization,
observation, stream messages, binary content, and multiplexing are rejected.
`LineDecoder` incrementally rejects overlong lines before retaining more than
the configured line ceiling, and rejects CRLF, blank, and partial records. The
typed decode functions reject invalid UTF-8/scalars, duplicate or unknown
members, and invalid wire values. Projection and expansion helpers connect this
restricted wire shape to the common semantic DTOs. Expanded effects still
require the common invocation/result authority validator. A mismatched operation
ID is fatal. Unauthorized or internally inconsistent results are classified as
application failures and do not terminate the persistent worker.

## Exercise the protocol

`access-processor-conformance` provides the deterministic exercisers that
validate the protocol independently. `ScriptedProcessor` runs the receiver role
from a serde-loadable scenario of matcher-to-action rules (continue, replace,
outputs, deny, terminal allow, synthesis, failure, overload, delay, durable
sections, never-respond, late results, disconnect, and deliberate wire faults
that a conforming SDK cannot otherwise emit). `processor-exerciser-jsonl` serves
a persistent sequential request-only child with an exact hello/ready exchange,
`processor-exerciser-stdio` serves exactly one active session over framed
stdin/stdout with metadata-only stderr diagnostics, and
`processor-exerciser-uds` owns a guarded private socket directory, pairs active
and observe sessions by family, and reconnects only with a new physical
identifier that reproduces the activated contract.

The transport tests compare applicable ordinary vectors and scripted scenarios
across embedded, framed stdio and Unix socket bindings. The SDK tests scoped
sessions separately. The
[JSON-lines corpus](../fixtures/access-processor-jsonl/README.md) includes
schemas, a Python exerciser and links to the corresponding common vectors.

```sh
scripts/check-access-foundation-fixtures.sh
cargo test --locked -p access-processor-protocol -p access-processor-sdk -p access-processor-conformance
```
