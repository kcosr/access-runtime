# Access Flow and TCP forwarding

[Documentation](README.md) · [Identity](identity.md) · [HTTP ingress](ingress.md)

## Admit a flow

AW Access Flow (AWAF) carries one IPv4 TCP destination and a workload identity
presentation before the application bytes. Servers accept v1 without execution
context and v2 with optional context. Writers emit v2.
`AccessFlowAcceptor::accept` checks the port policy and presentation and calls
the product's `AccessFlowAdmission::admit` under one deadline and cancellation
signal. Only successful admission yields an `AcceptedAccessFlow`.

The product owns listener publication, admission policy, authorization,
capacity, task lifetime and observations. It selects HTTP inspection or opaque
forwarding from trusted configuration and admitted destination facts. An HTTP
parse failure never authorizes opaque forwarding.

## Select a channel

On Unix, hand an already bound listener to
`UnixAccessFlowListenerAdapter::from_prebound`. The adapter reports physical
peer facts. The application owns path permissions, readiness, publication and
teardown.

For server-authenticated TLS/TCP, clients negotiate `aw-access-flow/2`. Servers
also accept `aw-access-flow/1` and check the AWAF version against the negotiated
ALPN. TLS 1.3 full handshakes work with or without HelloRetryRequest. Resumption
is disabled. The server retains the canonical kernel peer IP separately from
sanitized TLS facts. A product may use it to derive identity or execution
context without exposing it as a policy peer.

Use one coordinator with exclusive access to the TCP listener.
`TlsAccessFlowServerAdapter::accept` takes handshake capacity without waiting
and closes excess connections before allocating a task. It retries transient
failures, applies bounded cancellation-aware descriptor backoff and
distinguishes listener loss from per-connection saturation. Run
`TlsAccessFlowServerHandshake::establish` for accepted candidates. Call
`input.channel_facts.mark_admitted()` only after the required authentication and
admission checks. This releases pending and preface capacity. The physical
source stays charged until the stream drops.

Use `project_tls_client_resources` and `project_tls_server_resources` for the
[adapter resource projections](../crates/access-flow-tls/src/lib.rs). They
budget for active channels, transient handshakes, tasks and retained state. See
[resource measurement](verification.md#tls-resource-measurement).

## Relay transparent TCP

`AccessFlowRelay::new` checks the connector and descriptor and memory budgets.
On Linux, `prepare` binds the routes before `activate` starts accepting.
Products own interception and redirection.

`AccessFlowPortPolicy` selects all nonzero ports or a checked explicit set,
independently of product routing and authorization. HTTP listeners retain
explicit port sets. The relay supports the same all-port policy without storing
every port. Transparent relay admission rejects an original destination equal to
the accepted local endpoint or any configured relay listener endpoint before
opening an Access Flow channel. Direct connections to relay ports are therefore
rejected, including all-port routes. Redirected external destinations using
those same port numbers remain valid. The nondefault relay `test-support`
feature provides a synthetic original destination fixture for unprivileged
conformance tests only.

## Forward opaque TCP

`access-flow` provides checked `AccessFlowTcpLimits` and `forward_tcp_stream`
for an authorized admitted stream and its exact checked destination, with
`forward_access_flow_tcp` accepting the complete admitted flow directly.
Products must complete TCP policy and protected-destination checks before
calling either entry point. The forwarder dials IPv4 directly, supports
server-first protocols and independent half-closes, bounds buffering in both
directions, enforces connect/idle/absolute-lifetime limits and cancellation, and
reports successfully written payload bytes plus a sanitized close reason. It
does not parse HTTP, rewrite destinations, infer hostnames, or support UDP.

Set each timeout to a positive duration of at most 365 days and each direction's
buffer to 1 byte through 1 MiB. Lifetime includes dialing. Only successful
payload writes reset idle time.

## Enter HTTP processing

The cloneable `HttpAccessFlowService` consumes an already admitted AW Access
Flow and enters the same transparent HTTP/TLS pipeline. It assigns the fixed
local-workstation client `127.0.0.1:0`. Remote Access Flow retains the
`0.0.0.0:0` observation sentinel and no policy peer. Authenticated remote flows
key wire-body quota by principal, while disabled and anonymous remote flows key
it by the separately supplied exact peer IP. The service retains the checked
destination and identity plus the application-admitted effective execution
context through ordinary requests, CONNECT evaluation, and recursive inner MITM
requests. Plain TCP and AWAF v1 inputs carry no client context, though Access
Flow admission may select a server-derived effective context. Origin listeners
may instead project one checked configured execution context into every request.

A rejected Access Flow HTTP connection returns a structured sanitized diagnostic
with stable phase and reason tokens, optional canonical validated SNI, monotonic
elapsed time, and the admitted flow's sanitized checked identity attribution
plus optional checked execution context. Attribution contains only the exact
disabled, anonymous, or authenticated state and the authority-qualified
principal for authenticated identity. It excludes groups, bearer material,
expiry, and resolver generation. The diagnostic never exposes raw TLS, socket,
identity-manager, or library error text.

## Check the adapters

`access-flow-conformance` embeds the canonical normalized relay-plan projection
used to compare product adapters and a separate deterministic, move-only TLS PKI
fixture for adapter tests. It is not a product configuration schema. Its Unix
endpoint is adapter fixture data, while its `awaf_vectors` member references the
crate's existing channel-neutral AWAF corpus rather than duplicating wire bytes.

Treat the embedded certificate chain and private key as public test data. Never
use them outside tests. The [reference decoders](../fixtures/access-flow/) and
the Unix transport parity test exercise these contracts.

```sh
cargo test --locked -p access-flow-conformance --test transport_awaf_parity
```
