# Routing, transport pools and health

[Documentation](README.md) · [Forwarding](forwarding.md) · [Health registration](#health-registration-and-path-admission)

## Logical endpoints and physical paths

Forwarding intent contains the logical origin, a direct or parent route, TLS
policy, timeouts, bounded request and response policies, mutations, snapshot
references for redaction and capture, upgrade intent, provenance and opaque
typed credentials. It contains no raw credential material. Validation binds the
plan to its request and snapshot before execution. Managed plans additionally
bind one exact `ManagedNetworkPolicyRef`. HostEnforcer requires it on an
origin-derived direct route. Standalone validation rejects that capability.

A standalone generation supplies its global route and an
`AllowedForwardingRouteSet`. Each `DirectEndpointDefinition` specifies an
endpoint ID, origin-hop transport and either a fixed destination or an ordered
`TransportPool`. A fixed destination may override the application authority. A
transport pool requires an explicit DNS authority on the logical endpoint. The
authority controls TLS SNI and certificate verification, HTTP/1 `Host` and
HTTP/2 `:authority`. Omitting the override preserves the complete logical
authority including its port. Physical selection leaves the logical policy,
capture and audit URL unchanged.

| Direct use | Outer endpoint pool | Route selection |
| --- | --- | --- |
| Fixed definition | Absent | Use the fixed destination. |
| Transport pool | Absent | Reserve a path for the named endpoint. |
| Absent | Fixed definitions | Select a logical member with its fixed destination. |
| Absent | Fixed or pooled definitions | In policy order, attempt one reservation per logical candidate. Each pooled candidate scans its own paths. |

A generation can have up to 256 distribution policies and 256 outer endpoint
pools, each with at most 64 members. A member's weight is at most 100 and total
weight at most 4,096 per pool. The generation allows up to 4,096 member
references across outer pools.

Each transport pool contains 1–32 members. Pool IDs and member IDs are
case-sensitive strings of 1–128 ASCII letters, digits, dots, underscores or
hyphens. A pool requires unique member IDs and unique canonical host/port pairs.
One generation supports up to 256 transport pools with 4,096 members in total.
The reachable graph admits at most 4,096 concrete destinations, counting each
fixed destination once and every transport path once per logical endpoint. An
endpoint referenced by multiple routes shares its immutable definition. A
transport pool shared by different endpoints supplies addresses to each
application independently.

`AllowedForwardingRoutes` indexes logical definitions, direct permissions and
exact outer pool, policy and member relationships. It rejects conflicting
definitions. A `NamedDirectConnectEndpoint` represents the concrete destination.
Only a checked pool member can supply its transport pool and member IDs. The
graph checks this concrete endpoint under the authorized logical member.
`contains_monitor_path` also admits probes for pool-only members. Ordinary
direct forwarding requires a separate direct permission.

## Plan binding

The canonical domain `access-runtime/plan-binding/v7` uses disjoint direct
target tags. Tag 0 binds the origin, 1 a fixed direct endpoint and 2 a fixed
member selected by an outer pool. Tags 3 and 4 bind a direct transport path and
an outer member with a transport path respectively. Tags 2 and 4 prefix the
outer pool and distribution-policy IDs. Named targets encode the endpoint ID,
physical host, port, transport and optional authority. Tags 3 and 4 append the
transport pool ID and member ID, each prefixed with a big-endian 32-bit byte
length. The same request and plan bindings cover managed release handles, the
durable started event and its separately versioned terminal result.

See [origin credentials](forwarding.md#origin-credentials) for the transport
requirement bound into the plan.

## Distribution and affinity

Endpoint distribution uses `EndpointDistributionHasher::unkeyed(namespace)` for
deterministic SHA-256, or `::keyed(namespace, key)` for HMAC-SHA-256 with
zeroizing 32-byte key custody. The key prevents computing the rendezvous ranking
offline without it. Round-robin placement is independent of the digest. Both
modes encode the namespace followed by the NUL-terminated
`:endpoint-affinity:v1`, `:endpoint-ordinary:v1`, or `:endpoint-rendezvous:v1`
domain suffix. Affinity hashes append big-endian 16-bit-length-prefixed pool,
principal subject, a present marker byte `1`, and length-prefixed affinity. A
principal subject is byte `0` for anonymous, or byte `1` followed by
length-prefixed authority, kind, and ID. Rendezvous hashes append the 32-byte
source, length-prefixed pool and endpoint IDs, and the big-endian 16-bit ticket
index. Each member's weight supplies that many tickets. Ordinary sources append
length-prefixed pool, the 16-byte generation seed, and a big-endian 64-bit
counter, and remain record-free without affinity.

Cross-instance weighted rendezvous affinity requires matching hashing mode,
namespace, key (when keyed), canonical principal, pool/member IDs, weights and
eligibility. Changing mode or key remaps assignments. Frozen test vectors cover
both hashing modes.

## Stateful endpoint affinity

Use an `EndpointActivityCoordinator` per generation. Both stateful selectors use
`AffinityCachePolicy` and keep assignments local to this coordinator. A hit
keeps its endpoint across upstream protocols while that endpoint remains
eligible for the requested protocol. An entry expires when its last request has
been idle for the configured TTL. The next request then counts as a new
assignment, even with the reject policy. An unavailable live pin can reject or
rebind. Rebinding updates the shared pin for both protocols.

- `select_load_aware` places new sessions at the lowest projected load.
- For `select_round_robin`, call `register_round_robin` with the checked pool
  and a generation seed before activation. Runtime compiles a smooth weighted
  cycle in endpoint ID order and seeds one starting position per upstream
  protocol. Each committed miss or rebind advances past its chosen member.
  The scan tries each distinct member at most once, skipping drains and
  unavailable members. Hits and unsuccessful selections consume no turn.
  Supply the registered IDs, weights and policy with current drain times.

Without affinity both selectors minimize `(active requests + 1) / weight`,
breaking ties by weighted rendezvous. Activity includes live requests on direct
routes, other pools and either protocol. Idle pins have no load cost. Round
robin balances the number of assignments. Session lifetimes and work can vary,
so equal pin counts need not imply equal utilization.

Use `carry_soft_cache_from` at publication only when the digest inputs, pool
membership, endpoint definitions, weights and cache settings remain compatible.
It transfers unexpired pins across stateful policy changes, including pins on
temporarily unavailable endpoints. Compatible round-robin generations also
retain the rotation positions. Health and drain checks apply on each new use.

## Health registration and path admission

Create one `EndpointHealthRegistry::for_snapshot` for the finalized standalone
snapshot, with a clock, observer and instance seed. Its verifier belongs to this
registry and snapshot. Pass the verifier to `ForwardingExecutor::activate`
whenever the graph contains transport paths or the executor will receive any
request or probe permit. Register each transport member once, including its
initial exclusion state. Declare each reachable endpoint and enabled protocol
with `expect_endpoint`, then call `register_endpoint` for every declared
destination. Seal the registry before publishing the generation. An absent
declaration, conflicting destination or missing required registration fails
closed. The snapshot registry supports at most 8,192 monitored
destination/protocol pairs.

Fixed destinations can be explicitly unmonitored or use active monitoring,
passive monitoring or both. Every transport path requires active monitoring with
`RequireHealthyProbe`. Passive evidence is optional and may include a bounded
set of exact 4xx/5xx response statuses. A path's identity includes the logical
endpoint, transport pool, member and upstream protocol. Two endpoints using one
socket have independent application health. Any supplied permit, including one
for a fixed endpoint, must match the issuing registry, snapshot, exact
destination and protocol. An executor without a verifier accepts no permits.

For direct use, pair `reserve_endpoint` with
`EndpointActivityCoordinator::admit_direct` for activity accounting. All
endpoint distribution selectors reserve against the same registry while
evaluating logical candidates. Each endpoint and protocol has one seeded
round-robin cursor shared across direct and pooled use. A reservation scans at
most one rotation. It skips member exclusions, active warming or recovery,
cooldowns and occupied passive trials. A free passive trial can win alongside
ordinary paths. The cursor advances past the winning member, and an unsuccessful
scan leaves it in place. `set_transport_member_excluded` changes admission
through a member across all linked applications. Already reserved requests
retain their path.

An unavailable candidate follows the distribution policy's rejection or fallback
rule. A binding fault stops selection. The selected endpoint ID owns affinity,
weight and activity regardless of its path count. Keep the activity permit
through the response or upgraded session. Attach the exact `RequestHealthPermit`
even on active-only paths. A local preparation failure or a failed connection
never triggers a second path attempt for that request.

### Change generations

Carry state after sealing and before publication or probe startup. The first
successful request reservation closes carry for the whole registry.

A candidate generation can carry compatible evidence, phase, streaks, backoff
and absolute monotonic deadlines using `carry_endpoint_record_from`. Runtime
checks the exact destination and policy. Products also check their trust, probe
input and credential configuration. Stateful selectors may retain bounded
unexpired affinity assignments. Occupied trials, active probes, request counts
and permission to update the old generation stay with that generation.

## Health transitions

Runtime delivers health transitions and warming completion to the product
observer after releasing both health and activity locks. Events include the
logical ID, optional transport pool and member IDs, protocol and relevant cause
and phase. They contain no host, URL, transport error, affinity, principal or
secret. The synchronous observer must return promptly.

Each passive ejection starts a new recovery cycle for that path and protocol.
Outstanding requests admitted before the ejection can still finish. Their
results leave the cooldown, recovery trial and subsequent health streaks
unchanged. Only the current trial can release its slot. Active probes remain
independent of passive ejections.

## Active probes

Even a fixed probe destination needs an explicit upstream authority. Supply a
path starting with a single slash, at most 1,024 bytes, without a query,
fragment, ASCII whitespace or controls. Choose 1–16 distinct 2xx success
statuses. See
[probe inputs](../crates/http-access-runtime/src/endpoint_probe.rs).

Active probes check `active_cooldown_until` and acquire an independent
`ActiveProbePermit` with `acquire_endpoint_probe`. A member exclusion leaves
probes enabled. For transport paths, `ForwardingExecutor::probe_endpoint`
requires this exact single-use permit. The product owns scheduling and reports
the result through the permit. Probes accept optional
`EndpointProbeAuthentication` separately from the secret-free
`EndpointProbeInput`. Products prepare static values using
`credential_core::PreparedStaticCredential`, whose validation and rendering are
shared with ordinary request credentials, then call the activated executor's
`prepare_endpoint_probe_authentication`. Preparation rejects foreign credential
snapshot references, duplicate destinations, unknown endpoints or protocols, and
unsatisfied transport requirements. The resulting move-only, redacted handle is
bound to the exact executor, snapshot and complete probe input. The binding
includes the application, transport pool and member, physical destination,
transport and authority, protocol, probe path and success statuses.

Probe credential storage is capped at 256 fields and 1 MiB of combined field
names and rendered values, also subject to the ordinary request-head ceiling.
Products reserve generation storage before preparation, using
`PreparedStaticCredential::projected_secret_bytes`, and account for the handle's
retained bytes. Secret owners wipe their allocation on release. Source loading,
atomic reload, and the admission of retained generations remain product-owned.
The shared probe executor never performs credential-source I/O.

Each probe creates a fresh empty-body GET and publishes only its explicit
managed credentials after TLS and HTTP negotiation. It inherits no request,
identity, cookie, affinity, provider, or rule state. Authenticated header values
are marked sensitive and retain wiping owners through transport consumption.
Omitted authentication preserves anonymous probes. Both modes retain the
original total deadline, bounded response-head handling, and no-redirect
behavior. Response bodies are not consumed.

## Observe health and activity

Product-owned monitoring collectors use `EndpointHealthRegistry::try_observe`
and `EndpointActivityCoordinator::try_observe` with explicit row bounds.
Activity observation separately bounds active endpoint IDs, initialized pools,
and the total number of pool/endpoint cache-summary rows before copying any
state. These reads return immediately without a sample if a registry lock is
busy or poisoned, or if its count exceeds the supplied bound. They do not emit
transitions, reserve recovery trials, schedule probes, refresh affinity entries,
or prune expired cache entries. Health observation preallocates bounded row
storage before trying the registry mutex. It briefly excludes updates while
copying shared immutable metadata handles and fixed-size health state. Owned
endpoint IDs, policy arrays and public rows are built after releasing the mutex.
Health rows project expired cooldowns as half-open while leaving stored state
unchanged. Admission distinguishes ordinary requests, available or occupied
passive trials, and active warming, active recovery or cause-specific cooldowns
and member exclusions. Pool membership and logical draining may impose
additional restrictions. Use `EndpointHealthSummary::from_paths` with all rows
for one endpoint and protocol from the same sample. Any ordinary path yields
ordinary admission. Otherwise a free trial yields trial availability. The
remaining cases are blocked. Products must detect missing expected rows before
summarizing. The operational `snapshot()` advances cooldowns and emits
transitions, so collectors must use `try_observe`.

Active monitoring observations keep the latest completed attempt, actual backend
health evidence, and successful probe independently. Probe permits completed
with `ignore` record cancellation, binding faults or local limits without
replacing evidence or changing health. Dropping an unfinished permit records an
abandoned attempt. Diagnostic Unix timestamps accompany monotonic elapsed ages.
A configured probe's success does not establish the success of an authenticated
application operation. Compatible health carry preserves evidence while
resetting permit occupancy. Activity counts span the generation across direct
routes, pools and protocols. Cache counts report retained entries by stateful
pool and endpoint, including idle and expired entries awaiting ordinary
selection cleanup. Missing endpoints have zero entries. Initialized empty pools
have empty summaries. Counts are maintained with cache mutations, so observation
copies only endpoint summaries without scanning affinity entries. Repeated cache
hits do not increase retained counts. These counts are neither users nor active
requests nor cumulative hit/miss statistics. Direct routes, requests without
affinity, and stateless weighted selection create no cache entries.
`DistributionMember::drain_remaining_millis` provides a pure remaining-grace
observation for existing stateful affinity assignments.
