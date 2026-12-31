# Crate map

[Documentation](README.md) · [Embedding](embedding.md) · [Dependency direction](#dependency-direction)

Applications depend on the libraries. Libraries take checked values and traits
from callers and never depend on a product or its configuration types. Start
with the smallest crate that owns the operation you need.

## HTTP, credentials and policy

[Ingress and policy](ingress.md) · [Forwarding](forwarding.md) · [Processing](processing.md)

| Crate | Ownership |
| --- | --- |
| [`http-access-types`](../crates/http-access-types/src/lib.rs) | Dependency-light neutral values |
| [`http-access-url`](../crates/http-access-url/src/lib.rs) | URL and authority normalization |
| [`http-access-conformance`](../crates/http-access-conformance/src/lib.rs) | Versioned fixtures and consumer harnesses |
| [`http-access-policy-acl`](../crates/http-access-policy-acl/src/lib.rs) | Standalone ACL policy mechanics |
| [`credential-core`](../crates/credential-core/src/lib.rs) | Secret-safe credential contracts |
| [`http-access-runtime`](../crates/http-access-runtime/src/lib.rs) | Request/protocol runtime with bounded HTTP and logical WebSocket processing |
| [`http-access-mitm`](../crates/http-access-mitm/src/lib.rs) | TLS interception mechanics |
| [`http-access-redaction`](../crates/http-access-redaction/src/lib.rs) | Bounded redaction mechanics |

## Workload identity, channels and trust

[Identity](identity.md) · [Access Flow](access-flow.md) · [TLS trust](forwarding.md#client-trust)

| Crate | Ownership |
| --- | --- |
| [`access-async-contracts`](../crates/access-async-contracts/src/lib.rs) | Std-only boxed future and caller-owned cancellation contracts |
| [`access-execution-context`](../crates/access-execution-context/src/lib.rs) | Dependency-free checked execution-context values |
| [`access-flow`](../crates/access-flow/src/lib.rs) | Channel-neutral AW Access Flow codec and mandatory admission boundary |
| [`access-flow-conformance`](../crates/access-flow-conformance/src/lib.rs) | Versioned relay-plan and AWAF adapter fixtures |
| [`access-flow-relay`](../crates/access-flow-relay/src/lib.rs) | Connector-generic transparent TCP to Access Flow relay engine |
| [`access-flow-tls`](../crates/access-flow-tls/src/lib.rs) | Product-neutral checked TLS/TCP Access Flow contracts and adapter |
| [`access-flow-unix`](../crates/access-flow-unix/src/lib.rs) | Unix connector/listener adapter and physical peer facts |
| [`access-identity`](../crates/access-identity/src/lib.rs) | Workload identity, sensitive bearer, static resolution, checked dynamic-resolver identities, subjects, and projections |
| [`access-tls-trust`](../crates/access-tls-trust/src/lib.rs) | Product-neutral bounded TLS client trust preparation, native/custom sources, and projections |
| [`access-tls-trust-windows`](../crates/access-tls-trust/platform-windows/src/lib.rs) | Private Windows stable-source adapter for `access-tls-trust` |

## Framing and processors

[Processor protocol and SDK](processors.md) · [Receiver metrics](receiver-metrics.md)

| Crate | Ownership |
| --- | --- |
| [`access-processor-conformance`](../crates/access-processor-conformance/src/lib.rs) | Deterministic processor exercisers over JSON-lines stdio, framed stdio, and Unix sockets, with wire-fault injection and cross-binding suites |
| [`access-processor-protocol`](../crates/access-processor-protocol/src/lib.rs) | Strict semantic processor protocol v2 metadata DTOs, its restricted JSON-lines projection, capability negotiation, and invocation/result/finalization validation |
| [`access-processor-sdk`](../crates/access-processor-sdk/src/lib.rs) | Receiver and caller processor sessions: negotiation, charged concurrent dispatch, keyed observation ordering, cancellation, finalization, liveness, and shutdown |
| [`access-rpc-framing`](../crates/access-rpc-framing/src/lib.rs) | Channel-neutral bounded one-request/one-response framing |
| [`access-rpc-session`](../crates/access-rpc-session/src/lib.rs) | Channel-neutral bounded persistent multiplexed framing (framing v2) |

The [ownership checker](../tools/pipeline-ownership-check/src/main.rs) is a
development tool. The
[consumer harness](embedding.md#run-the-reference-consumer) builds as a separate
workspace.

## Dependency direction

Read `A -> B` as “A may depend directly on B”. The
[dependency checker](../scripts/check-dependency-direction.py) also lists
test-only exceptions. The Windows adapter is private to the trust crate.

```text
access-async-contracts -> (none)
access-execution-context -> (none)
access-flow -> access-async-contracts, access-execution-context, access-identity
access-flow-conformance -> access-async-contracts, access-flow,
                           access-flow-relay, access-flow-tls, access-flow-unix,
                           access-execution-context, access-identity,
                           access-tls-trust
access-flow-relay -> access-async-contracts, access-execution-context,
                     access-flow, access-identity
access-flow-tls -> access-async-contracts, access-flow, access-flow-relay,
                   access-tls-trust
access-flow-unix -> access-async-contracts, access-flow, access-flow-relay
access-identity -> access-async-contracts
access-processor-conformance -> access-async-contracts, access-processor-protocol,
                                access-processor-sdk, access-rpc-session
access-processor-protocol -> access-execution-context, access-identity
access-processor-sdk -> access-async-contracts, access-processor-protocol,
                        access-rpc-session
access-rpc-framing -> access-async-contracts
access-rpc-session -> (none)
access-tls-trust -> access-async-contracts, access-tls-trust-windows (Windows only)
access-tls-trust-windows -> (none)
http-access-types -> access-execution-context, access-identity
http-access-url -> http-access-types
http-access-conformance -> access-async-contracts, access-execution-context, access-identity,
                           http-access-url, http-access-types
http-access-policy-acl -> access-execution-context, access-identity,
                          http-access-url, http-access-types
credential-core -> http-access-types
http-access-redaction -> http-access-types
http-access-mitm -> http-access-url, http-access-types
http-access-runtime -> access-async-contracts, access-execution-context,
                       access-flow, access-identity, access-tls-trust,
                       http-access-url, http-access-types,
                       credential-core, http-access-redaction,
                       http-access-mitm
```

## Public boundaries

Keep Hyper, Axum, Reqwest and `http` types inside adapters. Expose neutral
policy facts and checked plan states. The
[client trust activation API](forwarding.md#client-trust) accepts a Rustls
builder without exposing roots or verifier internals.

Byte-stream contracts use Tokio asynchronous I/O traits. Specific adapter APIs
also use Tokio sockets (relay original destination and Unix listener adoption),
and the processor SDK uses Tokio deadlines. No public API takes a Tokio runtime
or executor handle. Some operations, such as starting a listener, must run
inside a Tokio runtime.
