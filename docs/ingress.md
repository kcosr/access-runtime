# HTTP ingress, TLS and access policy

[Documentation](README.md) · [Identity](identity.md) · [Routing](routing.md)

The application chooses the listener mode and can hand Runtime a prebound TCP
listener. Explicit listeners accept proxy traffic, transparent inspection uses
original destination evidence, and origin listeners serve requests for the
service itself. See [Access Flow](access-flow.md) for admitted streams.

## Request facts and policy

`http-access-types` does not expose a concrete HTTP stack. Transport adapters
validate framing first, convert method/header/body evidence into checked owned
values, and construct `InterceptedRequestFacts` once at ingress. Upgrade facts
distinguish WebSocket from other valid HTTP/1.1 protocols without carrying a
product transport object. Header facts use canonical lower-case name order and
retain the relative order of duplicate values. Adapters can validate borrowed
header-value bytes before extracting product-owned secrets, then retain only
policy-visible fields in facts.

`http-access-url` accepts only HTTP and HTTPS identities. It canonicalizes URL
components once, reconciles Host, HTTP/2 pseudo-fields, CONNECT, SNI, and
destination-port evidence, and returns closed sanitized error categories. URL
path components reject `%25HH` shapes that could become another escape after a
second decode. Query components are opaque, so they preserve canonical `%25HH`
bytes without recursively interpreting them. Malformed escapes and raw or
once-decoded NUL, control, and backslash bytes remain invalid. URL pattern
queries are ordered and duplicate-sensitive, and a pattern without a query
ignores the request query. Host label globs apply only to DNS names, so
IP-literal destinations require exact host patterns unless the whole-pattern
`**` is intended.

Transparent HTTP and HTTPS require a nonzero original destination port and an
equal effective request-authority port. An omitted authority port means the
scheme default. Nonstandard ports remain in the canonical URL. This extends HTTP
inspection to explicitly configured ports without changing explicit or origin
listener semantics.

### Ordered access rules

`http-access-policy-acl` evaluates bounded rules in order. The first match
controls the decision. If none matches, the snapshot default applies. Declare
sensitive header names in sorted, unique order and match them by presence only.

Delegate effects stay opaque until a consuming allow. Deny and pass discard
them, and pass resumes after the delegate with an exact snapshot- and
request-bound cursor. An optional checked execution-context predicate composes
with URL, method, peer, header, and identity categories using AND semantics. A
constrained rule never matches an absent context. Request-binding v4 includes
the exact optional context, original trailer declaration, and asserted subject
evidence so delegated resumption cannot change identity-protocol eligibility.

### Conformance

`http-access-conformance` embeds strict schema-7 suites for URL normalization,
authority reconciliation, matching, raw HTTP/1 and HTTP/2 framing, and
translation, plus binding, mutation, generation, and managed-wire cases.
Products consume the corpus through typed loaders rather than parsing fixture
JSON themselves.

## Origin listeners

Origin HTTP/1 accepts HTTP/1.1 origin-form targets with exactly one `Host`. It
rejects HTTP/1.0 and absolute-, authority-, and asterisk-form targets. Origin
HTTP/2 requires the listener scheme and `:authority`, with an optional equal
`Host`.

Origin HTTP and HTTPS listeners can provide an `OriginService` through
`StandaloneRequestFactory::origin_service`. Its optional URL claim runs on the
checked canonical target before ordinary request identity admission. Unclaimed
requests and failed URL checks retain ordinary authentication and rejection
order. The local service owns authorization for every claimed path, including
failures. It receives the method, checked URL, HTTP version, immediate peer,
framing flags and scoped private fields. Duplicate Authorization, Origin or
Content-Type fields, ambiguous framing and upgrades fail locally. The service
can read a body once under its own deadline and byte limit (at most 1 MiB).
Trailer frames are rejected. HTTP/1 closes on unread bodies. HTTP/2 isolates the
affected stream.

Origin service responses require status 200–599 and carry at most 4 MiB of
content plus 32 static fields totaling up to 8 KiB. The listener applies its
normal response field policy. An optional resource owner spans the write,
including downstream backpressure, until delivery, cancellation, or the
two-second write deadline. Products implementing a separate HTTP/1 socket can
use `http1::parse_request_head_with_fields` to inspect borrowed private fields
during parsing without retaining raw heads.

### Local responses

Runtime sets `Cache-Control: no-store` on the local failure responses it
generates. Set a cache policy explicitly on your own `OriginServiceResponse`
values, including errors. Forwarded responses retain their upstream cache
policy.

For a local refusal with an unread HTTP/1 upload, return
`StandaloneTerminal::Local` with `close_connection` set to true. With HTTP/2,
set it to false to publish the response while the upload is still in progress.
True explicitly resets that stream before response publication and leaves
siblings usable.

Product-owned response fields are removed from upstream response heads before
processing and from every ordinary response and trailer at downstream
publication, including provider/processor synthesis and upgrade responses.
Trusted product code may attach bounded local-only metadata with
`RuntimeResponse::with_trusted_local_headers`. These fields remain separate from
ordinary header views, share the local response header count/byte limits, and
cannot contain framing or hop-by-hop fields. The listener publishes them only
for explicitly product-owned names after successful local conversion. Failure,
cancellation, and response replacement discard them. A matching ordinary header
never supplies this provenance. HTTP/1, HTTP/2, and HEAD use the same rule.

## TLS certificate selection

`http-access-mitm` reads and activates each static listener identity once into a
cloneable opaque handle that can be reused by multiple immutable listener
selectors without reopening authored paths. Each selector has one required
default identity, at most 64 identities, and at most 256 exact canonical DNS SNI
mappings. Known SNI selects its mapped certificate. Unknown or absent SNI
selects the default. Selection does not consult Host or policy and retains only
the safe selected identity ID as TLS-session evidence. Identity activation
validates every certificate time window. Selector construction rejects
duplicate, missing, or unreferenced graph entries, validates each mapped leaf
DNS SAN (including ordinary SAN wildcard coverage), and preserves exact TLS
1.2/1.3 and HTTP/1.1/HTTP/2 ALPN. Activated identities and selectors expose no
mutation or reload API. Observing certificate path or content changes, or
revalidating certificate time windows, requires reopening the identity files and
producing a new activated identity before building new selectors. Cloning a
retained activated identity does neither.

## TLS interception

For CONNECT interception, use
[`http-access-mitm`](../crates/http-access-mitm/src/lib.rs).
`MitmIdentityManager` bounds concurrent issuance and caches server identities. A
managed caller supplies a `CaSignerHandle` and keeps the CA private key behind
the signer. See the
[process signer example](../fixtures/consumer-harness/managed/tests/process_signer.rs).

`StandaloneCertificateAuthority` signs locally. Standalone server certificates
carry a non-critical Authority Key Identifier. For a file-backed CA, issuance
uses the CA's Subject Key Identifier when present and derives an identifier from
the public key when absent. An empty or malformed identifier fails activation.
Persisted leaves missing the authority identifier are replaced on demand. Strict
clients still require a valid CA chain. Path-based identity storage requires
Unix. See [the standalone issuer](../crates/http-access-mitm/src/standalone.rs)
and [leaf validation](../crates/http-access-mitm/src/contracts.rs).

## Diagnostics

Operational facts use one checked sensitive-header union and sink-safe URLs.
Product code retains logging formats and the complete capture worker, JSON,
filesystem, and retention lifecycle. Final policy decision facts require the
sanitized checked identity attribution and retain the optional independently
admitted execution context, while local facts produced before admission may omit
either. Request-target reconciliation failures also invoke one prompt product
observation callback before policy preparation. The callback carries only a
stable rejection class plus checked listener, method, peer,
identity-attribution, and optional execution-context facts. Raw request-target,
authority, header, and credential bytes are never exposed by that boundary.
