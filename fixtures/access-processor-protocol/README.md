# access-processor-protocol fixtures

Language-neutral artifacts for semantic processor protocol v2. The Rust crate
[`access-processor-protocol`](../../crates/access-processor-protocol/src/lib.rs) is the reference implementation. Any other
implementation must pass the same corpus, including the cross-message checks
described below.

See the [protocol guide](../../docs/processors.md) for negotiation and
transport choices. From the Runtime root, run the structural checker and
the Rust semantic tests.

```sh
python3 fixtures/access-processor-protocol/reference_check.py
cargo test --locked -p access-processor-protocol
```

## Layout

```text
schemas/           JSON Schema (draft 2020-12) for every message plus common.schema.json
vectors/<message>/ golden metadata vectors, one JSON file per case
applicability/     scoped hello, acknowledgement, invocation and result cases
reference_check.py structural checks including independent frame decoding
frames/vectors.json byte-exact framing v2 frames, correlation cases, sequence cases
types.d.ts         hand-maintained TypeScript declarations mirroring the DTOs
```

### Schemas

One schema per message `type` (`hello`, `hello_ack`, `invoke`, `result`,
`finalize`, `finalize_ack`, `cancel`, `shutdown`, `shutdown_ack`,
`protocol_error`) plus `common.schema.json` holding shared `$defs`. Every
object schema sets `additionalProperties: false`. The schemas pin closed
discriminants, length and integer bounds, selected cross-field conditions
and patterns for identifiers, codes, headers and lowercase revision tokens.
Strict decoders also check duplicate keys, attachment bytes and relationships
across messages. Passing schema validation alone is insufficient.

The [Rust schema test](../../crates/access-processor-protocol/src/tests.rs)
checks each object-backed vector against its message schema. It requires
valid vectors to pass and the following error classes to fail schema
validation: `unknown_field`, `missing_field`, `unknown_discriminant`,
`invalid_identifier`, `invalid_code`, `invalid_header` and `invalid_value`.
The in-tree validator supports the subset of draft 2020-12 used by the
schemas, including `pattern`, `if`, `then` and `else`. Unsupported keywords
fail the test. Raw `metadata_text` cases go through the strict decoder.

### Exchange delivery identity

`exchange.delivery_complete` is unsequenced and has no view, projected stream,
revision, or related active operation. Its optional `source_attempt_id` identifies
the latest accepted/sanitized upstream response source, independently of the final
selected response's provenance. An upstream final response requires an attempt.
A local final response retains the attempt if one was accepted, including when
an upstream response is replaced before its head observation is published.
Local final provenance with no attempt proves no accepted upstream response
source; it does not prove that no transport bytes arrived. Exchange delivery is
not an ordering fence for independently queued source observations.

### Vectors

Each file under `vectors/<message>/` is one case:

| Field | Meaning |
| --- | --- |
| `message` | The message `type`; equals the directory name. |
| `name` | Unique case name within the message. |
| `expected` | `valid` or `invalid`. |
| `expected_error` | For invalid cases, the fixed error class (see `types.d.ts` `ErrorClass`). |
| `metadata` | The JSON metadata object, or `metadata_text` for raw text that is not well-formed strict JSON. |
| `attachments_hex` | Optional raw attachment region; descriptors must consume it exactly. |
| `context` | Optional cross-validation inputs (below). |

A decoder passes a case when strict decoding plus every context validation
yields `valid`, or when the first failure is exactly `expected_error`. Context
drives cross-message validation:

- `hello_ack` with `context.hello`: negotiate the acknowledgement against the
  hello (limits may only lower, features echoed exactly, reduced limits must
  cover every accepted binding).
- `hello` with `context.activated`: negotiate the activated contract, accept
  the candidate hello at its offered limits, and require the reconnect to
  reproduce the contract with a new physical session id.
- `invoke` with `context.hello`/`hello_ack`: validate the invocation against
  the negotiated session (binding, event, stage, allowed-set narrowing, view
  and metadata-only linkage, synthetic inclusion, attachment limits).
- `result` with `context.invocation` (plus hello/ack): validate the result
  against its pending invocation (exact event/operation/unit/basis revision,
  effects within both binding and invocation authority, stage-valid synthesis,
  `prepared` presence, coverage per binding). With `attachments_hex`, text
  replacements and synthetic text messages must be UTF-8.
- `finalize_ack` with `context.finalize`: operation id and action must match
  and the state must be possible for the action.

The corpus covers every payload kind, every event (asserted per event, not
only per payload kind), every active result variant, every observation
result, both synthesis kinds, and every control kind with at least one valid
and one invalid case, plus cross-language cases: complete active and observe
hello/ack bindings including
metadata-only linkage and synthetic inclusion, field omission and unknown
fields, wrong event/payload/stage/view combinations, capability elevation,
attachment reference/count/length mismatches, stale revision tokens, illegal
output and finalization grants, illegal result combinations, and
source-versus-view sequence and gap handling.

#### Contract decisions pinned by the corpus

The reference decoder and vectors pin these wire-shape requirements for every
implementation:

- `stream.server_messages` synthesis carries a required `after` field
  (`keep_open | close`, `result/effects-synthesize-server-messages`): the
  runtime owns the stream after a synthetic batch and the receiver must state
  whether the stream stays open or closes after that batch.
  This is request-direction authority for `stream.message.client`; a
  server-direction binding cannot synthesize more server messages, return
  typed outputs, or require operation finalization. Invalid binding and
  invocation vectors pin each rejection independently.
- An active `stream.message.*` invocation carries `envelope_kind = data` only
  (`invoke/invalid-active-end-stream`): end-stream envelopes propagate through
  the relay after every earlier unit resolves and are observed, never
  dispatched as active units.
- A synthetic HTTP response status is `200 ..= 599`
  (`result/invalid-synthetic-status`): the runtime never synthesizes an
  informational response, and a synthetic status above 599 has no wire
  meaning.
- Synthetic HTTP response bodies are canonical identity, so
  `Content-Encoding` is forbidden alongside runtime-owned connection and
  framing headers (`result/invalid-synthetic-content-encoding`).
- A binding that bounds `access.request.context` declares the metadata-only
  grant shape for every event it bounds: no replacement, `coverage =
  forbidden`, no finalization (`hello/invalid-metadata-only-binding-with-coverage`).
  Invocation authority narrows the binding exactly, so this is the only shape
  under which the metadata-only unit can dispatch.
- Every granted synthetic kind must be stage-valid for at least one bound
  stage (`hello/invalid-synthetic-not-stage-valid`); otherwise the
  `synthesize` authority is unreachable.
- `attachment_bytes_each` and `attachment_bytes_total` are bounded by the
  32-bit attachment region of the framing header
  (`hello/invalid-limits-above-frame-ceiling`).
- Active-response vectors cover the complete publication-safe matrix:
  finite `http.response.unit` continue, deny, replacement, and HTTP-response
  synthesis; server WebSocket text and binary replacement; server Connect and
  gRPC data-message replacement; and bounded SSE event-data replacement. The
  HTTP result cases bind the exact response-stage revision, including a stale
  basis rejection. Per-profile `invalid-active-*-published` vectors prove
  that no active effect is dispatched after the finite-response head or
  current-message publication fence crosses. `invoke.schema.json` pins the
  finite HTTP state to `head_uncommitted`, while the semantic validator
  narrows active logical messages to `message_uncommitted`. SSE replacement
  bytes are validated as UTF-8 before the runtime rebuilds event framing.
- Effective logical units terminate with the direction-specific
  `stream.view_complete.client` or `stream.view_complete.server` observation
  rather than reusing `stream.message.*` or HTTP `view_complete`. Its common
  `stream_view_complete` payload carries logical direction, framing profile,
  producing source sequence, final revision, observation integrity, and a
  profile-accurate outcome. Connect/gRPC and other exact-delivery profiles use
  `delivered | not_published | delivery_failed`; SSE uses
  `published | not_published` because its Runtime completion records only the
  first-byte publication fence. The envelope carries both the linked source
  attempt and the projection stream on which the terminal sequence is ordered.
- Active bindings require tagged `profile_selection`: metadata is `unprofiled`,
  exact content names one parser, and `receiver_scope` delegates selection to
  an admitted scope. Observation bindings retain exact optional `payload_profile`.
  Both binding classes require sorted, unique `selected_headers`; projected
  HTTP head and trailer names must be selected. `hello.applicability_scopes`
  and `hello_ack.accepted_scope_contracts` are required lists, empty for ordinary
  sessions. Scope candidates must fit caller transport, header, and byte grants;
  reconnects reproduce selection and scope contracts exactly. Scoped coverage
  uses `when_supported`, and classification cannot grant replacement authority.

### Frames

`frames/vectors.json` follows the `fixtures/access-rpc-session` convention:
`vectors` are complete framing v2 frames (24-byte header, metadata,
attachments) as hex with the expected lane, kind, correlation, metadata, and
attachment bytes; every metadata body is a valid semantic v2 message named by
`message`. `correlation_cases` script the new-versus-reused correlation rules
(`admit`, `admit_finalize`, `result`, `finalize_ack`, `cancel` steps with the
expected disposition; optional `limits.in_flight`, `limits.finalize_in_flight`,
and `limits.retired` size the registry). Peer identifiers are admitted against
a high-water mark with an out-of-order window of `in_flight +
finalize_in_flight` identifiers. An identifier outside that window is
`unknown` unless exact pending or retired state still names it; only replies
for exact retired records are ignored, preserving family checks without
guessing that a skipped identifier was issued. A `cancel` naming a
never-admitted identifier is `unknown` (fatal) while one naming a finalization
is `wrong_family` (fatal). `sequence_cases` script per-stream sequence tracking:
contiguous records, visible gaps, locally dropped records that taint
integrity without a visible gap, regressions, and zero-message half-close.
Trackers retain a bounded completed-key tombstone set so an immediately reused
stream identity is rejected without consuming open-stream capacity.

## Scoped applicability corpus

`applicability/{hello,hello_ack,invoke,result}/` contains the semantic v2 scoped
contract vectors. Runtime's golden corpus and schema tests and the independent
reference checker discover this group alongside `vectors/`. It covers complete
scope admission, bounded parser/header grants, metadata and content dispatch,
exact selected coverage, known exclusion, unknown policy, and invalid scope,
generation, profile, and outcome combinations. The existing transport exerciser
uses the ordinary `vectors/` group; scoped physical-session behavior is exercised
by the SDK scoped integration tests.

Finite `http.response.unit` invocations can use receiver scopes at
`response_head_uncommitted`. They carry `unit_kind: "http_response"` and a
required `connection_context` containing the original request method, checked
destination, and request headers bounded by the scope context binding. Response
parser required headers are checked against the response payload headers, not
the request context. Each response is classified independently; a request
classification grants no response parser authority. Response scope transports
use complete finite HTTP representations with no message framing or coding
fields. Streaming response events remain outside scope transport grants.

## Observation ordering

Effective-upstream ordinary HTTP projections also admit `http.request.head`,
`http.request.body_chunk`, and `http.request.trailers`. Each record requires the
projection observation stream ID, checked current revision, and ordered sequence;
an optional source-attempt link does not replace projection identity. These
records terminate through HTTP view completion tied to the actual upstream
publication fence, not source completion. Source views retain their source-only
identity contract; effective-downstream response phases remain inadmissible.

Observation sequence spaces belong to each negotiated binding subscription:
source keys include binding, exchange, source attempt, and direction; projection
keys include binding, exchange, and observation stream. Completion or a local
omission taints only that subscription. Receiver ordering uses the same binding
boundary and distinct source/projection namespaces; a blocked raw subscription
cannot stall a sibling logical subscription. Real source identities remain shared
across subscriptions; they are never rewritten to avoid ordering collisions.

## Active enforcement

Active bindings carry `enforcement = enforce | audit` (omission means enforce).
An audit binding derives the required `audit_enforcement` feature; acknowledgement
must echo it exactly, and reconnects cannot change the admitted mode. Passive
observation bindings do not carry this field. Receivers return normal decisions
and callers validate the entire result before suppressing enforcement. Audit does
not waive validation, failure policy, finalization, or accounting. A receiver that
prepares state only on approval must also prepare audit denials that may proceed.

The SDK rejects audit sessions unless the product explicitly enables
`ReceiverConfig::with_audit_enforcement_support(true)`. Handlers read the trusted
negotiated mode through `InvocationContext::enforcement()`; invocations cannot
override it. Finalize messages and the unique last finalizer contract are unchanged.

## Maintain the corpus

The files are the source of truth and are maintained by hand. Keep the Rust
crate, `types.d.ts`, and the schemas in step whenever a shape changes, and add
a valid and an invalid vector for every new variant.
