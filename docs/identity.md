# Identity and execution context

[Documentation](README.md) · [HTTP ingress](ingress.md) · [Access Flow](access-flow.md)

`access-identity` separates disabled, anonymous and authenticated states. A
principal ID is meaningful within its authority. An execution context is an
independent, non-secret label matching `[a-z][a-z0-9_-]{0,63}` exactly. The
application owns context allowlists and authorization. Validation does not trim
whitespace or change case.

## Listener admission

Listener identity is one checked contract with independent requirement, evidence
source, and transport-appropriate credential carrier. Direct explicit HTTP/HTTPS
and origin listeners support anonymous optional identity, token, mapped kernel
peer, either agreeing source, or both agreeing sources. The product supplies an
immutable per-listener `HttpIngressBindingLookup`. Its `HttpIngressPrincipal`
pairs the resolver's checked authority with the principal identifier, so equal
identifiers in separate namespaces stay distinct. The product resolves kind and
memberships in that catalog. The runtime preserves the qualified selector and
consults the binding lookup only with the canonical immediate TCP peer, never a
forwarded header. Principal mappings provide evidence. `HttpIdentityAdmission`
resolves the complete principal and groups against a live catalog generation.
Ordinary requests resolve independently. CONNECT freezes the admitted result and
retirement capability for all decrypted requests. Inner requests cannot replace
that identity. A direct TCP listener uses the matching binding's execution
context when present, otherwise its configured listener context. If neither is
set, the connection has no execution context.

Set a static context on explicit TCP listeners with
`ListenerConfig::with_explicit_execution_context`. It persists through CONNECT
and inner requests. Direct transparent TCP listeners require disabled identity.
Access Flow passes in the identity and effective context from flow admission.

Disabled or peer-only identity preserves application `Authorization`. Token
carriers consume the selected protected field. Only origin HTTPS supports
Authorization-bearer identity. It accepts one case-insensitive `Bearer`
presentation with one ASCII space. Origin HTTP permits only disabled, anonymous
optional, or peer-only identity. Reusable credentials require origin HTTPS.
Non-loopback explicit HTTP likewise forbids reusable credentials but permits
peer-only identity. Missing required or invalid Basic identity returns a
non-cacheable `407` challenge. Authorization identity returns `401`, ambiguous
Authorization returns `400`, and X-AW identity returns `403`. Denied peer
identity or conflicting principals returns `403` without a login challenge.
Unavailable identity resolution never becomes anonymous.

### Authentication capacity

Explicit HTTP/HTTPS and origin HTTPS token-capable listeners sample the checked
per-connection credential capacity from `HttpIdentityAdmission` once at
connection creation. Existing connections retain that semaphore across product
publication. Only presented credentials consume permits. Peer-only lookup does
not consume password-verification capacity. Access Flow remains subject to the
product's shared process-wide authentication capacity.

When policy selection requires deferred authentication, the request factory can
use `StandaloneIngress::authentication_budget` to claim a slot from the same
per-connection pool as the initial HTTP bearer check. Hold the permit only
during the lookup.

## Explicit proxy Basic identity

Explicit HTTP and HTTPS listener contracts may select
`optional_proxy_authorization_basic()` or
`required_proxy_authorization_basic()`. Runtime consumes one
`Proxy-Authorization: Basic <base64>` field before product preparation. The
decoded username must be an exact principal ID. The password is a raw token
admitted by the bearer resolver, and its resolved principal must match the
username. The bounded parser requires canonical standard Base64, a valid
principal identifier, and the 32–4096 ASCII `tchar` token grammar. Decoded
credentials use clearing storage. Provider `Authorization` remains intact.

Missing required or invalid Basic credentials return HTTP 407 with the fixed
`Proxy-Authenticate: Basic realm="Access"` challenge and
`Cache-Control: no-store`. Duplicate or mixed proxy/X-AW presentations are
rejected. Optional mode admits missing credentials as anonymous. Invalid
presented credentials still fail closed. An unavailable resolver returns 503.
Basic identity is restricted to explicit listeners, and explicit HTTP requires
loopback for reusable credentials.

Outer HTTP/1 CONNECT admission binds the checked principal and retirement
lifetime to the MITM connection. Inner requests inherit that identity, preserve
application Authorization, and reject new identity presentations. Credentials
are not forwarded to the origin. HTTP/2 CONNECT remains deny-only.

## Bearer provenance

Verified bearer provenance is retained separately from policy-visible identity
facts. Admission adapters may bind the SHA-256 fingerprint of an authenticated
bearer to `AdmittedIdentity`. HTTP request and CONNECT descendants retain that
private capability alongside the original identity lifetime. Products may
publish it through a guarded credential path to an authenticated recipient. It
is absent from provider facts and ordinary diagnostics, and its `Debug` output
is redacted. Peer-only and anonymous admissions do not carry bearer provenance.
The protected identity-projection headers are forbidden in request and response
trailers.

## Asserted subjects

`access-identity` keeps asserted names separate from authenticated principal
facts. `AssertedSubjectName` checks the exact, case-sensitive 1–128 byte ASCII
`[A-Za-z0-9._@+-]` grammar and exposes its value only through a deliberate
private operation. Diagnostics redact it. `AssertedSubjectEvidence` binds an
admitted service caller, ingress scope, subject namespace/name, disposition, and
fresh 32-byte security generation to the exact effective identity. Subject
disposition requires an admitted human. Caller disposition keeps the exact
service identity. Binding construction rejects evidence attached to a different
effective identity. These contracts add no principal-free identity state and do
not change the principal-only provider projections. Products own name
resolution, publication and retirement. They must mint a fresh security
generation for each changed snapshot, including a change that restores an
earlier configuration.

## Dynamic identities

A product whose resolver establishes identity facts per presentation, rather
than from an immutable catalog, mints them with
`AuthenticatedIdentity::dynamic`. It declares the resolver's authority and size
ceilings once with `DynamicIdentityLimits` for principal identifier bytes, group
count, and group identifier bytes, each within the hard bounds shared with
static catalogs. Construction rejects an identity outside that authority or over
a ceiling and applies the same group canonicalization and membership invariants
as catalog identities. `ResourceProjection::with_dynamic_identities` raises the
complete provider identity projection bound to the declared ceilings, so
processor sizing covers every admissible dynamic identity without truncation.
The protocol uses the same identity projection for catalog and dynamic
identities.

A dynamic identity carries a product-supplied `IdentityStamp` where a catalog
identity carries its resolver generation. The stamp takes part in identity
equality and in the canonical identity binding, under a state tag distinct from
resolver-generation identities. Identities that differ only in stamp are
therefore distinct, and an authorization bound to one cannot complete for
another. The product derives the stamp from every fact that affects
authorization. The request-binding conformance corpus fixes the complete
canonical bytes and digests of a dynamic identity, of the same identity under a
different stamp, and of their resolver-generation counterparts with equal facts
and equal opaque bytes.

### Application attachments

A dynamic identity may also carry one immutable `IdentityAttachment`, an opaque
product-owned value. It is part of the checked `IdentityContext`, so the product
reads it wherever it receives that context, including
`StandaloneIngress::identity` and `RuntimeRequest::identity` for request-scoped
admission, an outer CONNECT and the requests inside its tunnel, upgrades, and
Access Flow HTTP, and `AdmittedIdentity::into_parts` for opaque TCP. Shared code
never inspects it. It is excluded from equality, bindings,
`IdentityAttribution`, `ProviderIdentityProjection`, serialization, and `Debug`
output.

The authorization facts in an attachment stay frozen for the lifetime of the
identity that carries them. Shared code compares and binds only the stamp, so
when any such fact changes the product retires the admissions made under the old
identity and mints a new identity with a new stamp and a new attachment. The
attachment payload must implement `RefUnwindSafe`. Plain immutable data
qualifies automatically, and a payload with unsynchronized interior mutability
is rejected at compile time, so identities remain unwind-safe without
assertions.

## Retirement

The capability bound at admission scopes retirement. `AdmittedIdentity` accepts
any `AccessCancellation`. One shared by a resolver generation signals all of its
admissions together, while one owned by a single identity signals only that
identity's exchanges, tunnels, upgrades, and flows and leaves other identities
from the same resolver live. Retirement is best effort. The runtime ends work at
its normal cancellation points. An admitted request may finish, and bytes
already in flight may still arrive. There is no exact completion-time or
outcome-label guarantee. Existing request, idle, and upgrade timeouts still
apply. An identity's own expiry continues to bound its admissions.
