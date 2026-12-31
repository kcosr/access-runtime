# Access Runtime documentation

[Project overview](../README.md) · [Embedding](embedding.md) ·
[Crate map](crates.md) · [Verification](verification.md)

## Follow a request

1. **Accept a connection.** Use [HTTP ingress](ingress.md) for an explicit,
   transparent or origin listener, including
   [TLS interception](ingress.md#tls-interception). [Access Flow](access-flow.md)
   carries an admitted destination and workload over a Unix or TLS/TCP
   channel. An authorized opaque TCP flow can skip HTTP entirely.
2. **Establish who is calling.** [Identity and execution context](identity.md)
   covers peer and token evidence, CONNECT inheritance and identity retirement.
3. **Authorize the target.** [Request facts and policy](ingress.md#request-facts-and-policy)
   describes canonical URLs, rule order and delegated decisions. The product
   decides which requests to allow.
4. **Select a destination.** [Routing and health](routing.md) separates the
   logical origin from a physical path. [Forwarding](forwarding.md) binds
   network checks, [TLS trust](forwarding.md#client-trust) and
   [credentials](forwarding.md#origin-credentials) to the selected plan.
5. **Inspect unpublished content.** [Processing and resource limits](processing.md)
   explains what a hook can change, how to budget for retained bytes and
   when to apply [native redaction](processing.md#native-redaction).
   See [finite HTTP units](http-units.md), [Connect and gRPC](streaming.md),
   [WebSocket](streaming.md#websocket-messages) and
   [server-sent events](streaming.md#server-sent-events).
6. **Track the outcome.** [Observation and completion](observation.md)
   distinguishes a complete source, the selected content, the start of
   publication and final delivery.

## Build a processor

Start with [the protocol and SDK](processors.md) for grants,
[RPC framing](processors.md#framing), receiver scopes, ordering and
cancellation. Check an implementation against the
[semantic corpus](../fixtures/access-processor-protocol/README.md) or the
[restricted JSON-lines profile](../fixtures/access-processor-jsonl/README.md).
Use [receiver metrics](receiver-metrics.md) to interpret capacity, latency and
missing samples.

## Change the workspace

[Contributing](../CONTRIBUTING.md) describes the review process.
[Verification](verification.md) covers prerequisites, the independent consumer,
policy checks and platform coverage. [Release checks](../RELEASE.md) start from
a clean source revision.
