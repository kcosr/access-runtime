# Forwarding, credentials and client trust

[Documentation](README.md) · [Routing and health](routing.md) · [Embedding](embedding.md)

## Validate the plan

`http-access-runtime` owns transport-neutral request/response bodies,
non-cloneable executable plan states, provider and sink contracts, snapshot
leases, typed bounded best-effort decision admission, durable started and
terminal audit obligations, clocks, and the sealed managed connector contract.

Use `SnapshotLeaseInput` to register immutable managed network policies and
prepared TLS trust with exact snapshot and generation checks. The product
chooses trust sources before activation. The request path does no root-store
I/O. Checked CIDRs, address-class grants, protected endpoints and wildcard
listener ports stay with the policy. Managed validation retains the resolved
policy so a caller cannot select a different policy ID at execution time.

Each provider invocation can mint a single-use request-lineage capability that
accepts only the exact admitted request brand at the same or a sanctioned newer
revision. Exchange construction atomically consumes that capability with the
returned plan and request.

## Resolve and dial

The shared forwarding network guard accepts up to 512 protected listener binds,
independently of the listener protocol. This includes named origin and Access
Flow listeners. Every configured bind remains subject to overlap validation and
protected-destination checks. A reserved control subtree can use a dedicated
bind or share an existing listener. Its canonical callback path is
`<base>/external-auth-callback`.

`ForwardingNetworkGuard` performs synchronous target preflight, one bounded
request-bound resolution, live-address checks, peer pinning and private dialing.
For selected transport paths, bind the preflight to the request and call
`ForwardingExecutor::resolve_with_health_permit`. The executor checks the
allowed route and exact generation, registry, path and protocol before DNS. Use
the same reservation for execution. A missing or substituted permit fails before
credential publication and dialing, including for streaming requests and
upgrades. Fixed routes can omit a permit.

## Origin credentials

[`credential-core`](../crates/credential-core/src/lib.rs) keeps secret-bearing
and request-bound values non-cloneable and non-serializable. Plans carry typed
references. Resolve and publish credentials only on the authorized hop after
validating the final target and transport.

Origin credential mutations declare their minimum transport protection.
`CredentialTransportRequirement::TlsRequired` requires TLS but permits a
configured insecure trust policy. `TlsVerified` additionally requires
certificate and hostname verification, using system roots, custom roots, or
their combination. It rejects both cleartext and insecure TLS.
`CleartextAllowed` permits either transport. The checked forwarding plan rejects
credentials whose requirements do not match the selected endpoint's actual
origin-hop security, and binds the requirement into the plan's canonical
identity.

## Parent proxy authentication

Standalone forwarding is owned by one generation-bound `ForwardingExecutor`. Its
optional `ParentProxyAuthentication` selects either the ACL-specific identity
presentation or standard Basic authentication to the configured parent. Basic
credentials are activated from caller-supplied UTF-8 username/password material,
retained in zeroizing storage, and published only on the parent hop. They never
replace or enter origin credential publication.
`ParentProxyConnectMode::Challenge` sends an unauthenticated CONNECT first and
permits one authenticated retry after a valid Basic 407 challenge, using a fresh
connection to the same pinned parent. Both connections and TLS handshakes share
the original connect deadline and cancellation. `Preemptive` sends Basic on the
first CONNECT without a retry. Ordinary HTTP forwarding always publishes Basic
preemptively and never replays a request body after a challenge.
Immediate-parent 407 responses become generic 502 `upstream failed` responses,
with `ParentAuthenticationFailure` classification retained in
`HttpTerminalCause::ParentAuthentication` for operator diagnostics. A response
from inside the origin TLS tunnel is not a parent challenge. For parent Basic
authentication, both `TlsRequired` and `TlsVerified` require verified TLS.
Prefer `TlsRequired` over `CleartextAllowed`, which permits unprotected or
unverified parent transport. Loading files/environment variables and reload
policy remain product-owned.

## Client trust

[`access-tls-trust`](../crates/access-tls-trust/src/lib.rs) prepares native,
custom or combined certificate sources under bounded loading and validation
rules. `TlsTrustRegistration` also supports an explicit insecure mode. Only
select it when the applicable transport requirements permit it.

Semantic TLS trust APIs return no roots, verifiers, providers, or transport
configuration. The sole Rustls activation method is
`PreparedTlsClientTrust::install_into_rustls_builder`, which consumes the
caller-owned `ConfigBuilder<ClientConfig, WantsVerifier>` and returns
`ConfigBuilder<ClientConfig, WantsClientCert>` while preserving the caller's
provider and remaining policy choices. Prepared trust also exposes an opaque
generation-independent compatibility binding over the exact trust mode and
canonical effective certificates. It excludes authored source paths and
generation IDs, permitting equality-based TLS pool reuse without exposing
certificate or verifier material.

## Execution and cancellation

Use `ForwardingCancellation` to propagate listener cancellation through shared
asynchronous execution.

The executor privately owns direct and parent HTTP negotiation, client TLS, late
credential publication, request streaming, bounded response and driver lifetime,
and upstream upgrade negotiation. Products supply only neutral observation,
admission, retention, cancellation, terminal, credential-resolver,
response-scoped downstream-abort, and temporary downstream-upgrade handoff
capabilities. A private response actor enforces origin, idle, absolute, and
downstream-backpressure lifetimes even when the consumer is not polling. After
the complete upstream message end is admitted, private connection-driver cleanup
uses the earlier of its one-second bound and the original absolute deadline as a
successful cleanup cutoff. Response idle is suspended during that cleanup and a
fresh idle window begins when tracked downstream end delivery is published. The
absolute deadline is never reset, and cancellation still cancels the exchange.
Admission and generation ownership remain retained through downstream abort and
terminal completion. Upgrade handoff performs bounded asynchronous preparation
before a synchronous single-use ownership commit, so cancellation or rejection
cannot detach the session from its terminal, admission, or retention
obligations.

For completion and delivery semantics see [observation](observation.md).
