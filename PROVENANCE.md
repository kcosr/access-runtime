# Source Provenance

This file records source moved into this repository. Every moved block must name
its source repository, immutable source commit, original path, destination,
license, material modifications, and the phase that performed the move.
Phase labels identify historical work on the source. They do not indicate
crate versions or supported protocol versions.

## acl-proxy

### URL normalization and matching

- Source repository: `acl-proxy`
- Source commit: `1bf7efb8c23d58d5d4b4b7d709e96c69ca9cbe16`
- Original path: `src/url.rs`
- Destination: `crates/http-access-url/src/`
- License: MIT
- Phase: P03
- Material changes: public versionless API, transport-neutral checked value
  storage in `http-access-types`, sanitized closed error categories, neutral
  host rendering names, and conformance-driven tests. The accepted P01
  normalization and component-aware glob semantics are preserved.

### Authority reconciliation

- Source repository: `acl-proxy`
- Source commit: `1bf7efb8c23d58d5d4b4b7d709e96c69ca9cbe16`
- Original path: `src/proxy/authority.rs`
- Destination: `crates/http-access-url/src/`
- License: MIT
- Phase: P03
- Material changes: `http::Request`, URI, and header-map inputs are replaced
  by ordered transport-neutral evidence. HTTP/1 forms and HTTP/2 pseudo-fields
  remain distinct and produce the same canonical authority contract.

### Conformance inputs

- Source repository: `acl-proxy`
- Source commit: `1bf7efb8c23d58d5d4b4b7d709e96c69ca9cbe16`
- Original paths: `tests/fixtures/golden/normalized-urls.json`, URL and
  authority tests in `src/url.rs` and `src/proxy/authority.rs`, and framing
  matrices in `src/http1/` and `src/proxy/headers.rs`
- Destination: `crates/http-access-conformance/data/`
- License: MIT
- Phase: P03
- Material changes: product-free stable case IDs, strict versioned fixture
  envelopes, sanitized error codes, and uppercase-hex raw wire bytes.

### Bounded redaction engine

- Source repository: `acl-proxy`
- Source commit: `172d9d68fabc379fda80dd6ffb1bfc5128109c6b`
- Original paths: `src/redaction/snapshot.rs` and the redaction matcher
  projection/compiler blocks in `src/config/compiler.rs`
- Destination: `crates/http-access-redaction/src/` and
  `crates/http-access-conformance/data/redaction.json`
- License: MIT
- Phase: P08
- Material changes: removed product config, environment, pool, capture, codec,
  WebSocket, and registry ownership; replaced raw allocation, pointer, and
  volatile-wipe code with safe exact zeroizing boxed primitive arrays; added
  neutral prepared specs, anonymous external-literal slots, exact
  `RedactionRef` binding, generic caller-charged segmented buffers, sanitized
  errors, checked pre-activation projections, and shared conformance fixtures.

### Standalone request pipeline

- Source repository: `acl-proxy`
- Source commit: `765996bc047e7f8513fb25704bd3dd3d62439725`
- Original path: `src/request_pipeline.rs`
- Destination: `crates/http-access-runtime/src/pipeline.rs`
- License: MIT
- Phase: P10
- Material changes: public versionless documented API, shared-crate imports,
  non-exhaustive sanitized error, and consuming lineage/dispatch/drop semantics
  with the complete unit suite moved beside the implementation. The
  independently authored extension adds bounded complete-request
  authorization after terminal rule selection, byte-exact replay on allow,
  generic deny, validated local response synthesis, explicit failure policy,
  caller-owned cancellation, and monotonic deadlines.

### HTTP header hygiene and target preparation

- Source repository: `acl-proxy`
- Source commit: `10ee8e8a90b6753937f25848488a9db9ec10aa92`
- Original path: `src/proxy/headers.rs`
- Destination: `crates/http-access-runtime/src/header_hygiene.rs`
- License: MIT
- Phase: P10
- Material changes: replaced Hyper, `http`, body, extension, and upgrade-handle
  ownership with bounded transport-neutral checked fields; derived target form
  from the checked route; preserved exact upgrade, hop-header, protocol
  translation, and response-cleanup semantics; added redacted debug output and
  explicit header/target resource ceilings.

### Forwarding network foundation

- Source repository: `acl-proxy`
- Source commit: `f8f248ff7367472a00b9207513f78192e2578039`
- Original paths: `src/destination/mod.rs`, `src/destination/connector.rs`,
  `src/destination/local.rs`, and address-normalization helpers in
  `src/network.rs`
- Destination: `crates/http-access-runtime/src/forwarding_network.rs`
- License: MIT
- Phase: P10
- Material changes: replaced product config and request ownership with a
  versionless transport-neutral API; introduced checked network facts and
  opaque consuming preflight, prepared, and resolved tokens; preserved bounded
  one-shot DNS resolution, complete-answer validation, live-interface checks,
  peer pinning, and ordered candidate attempts; limited injected network
  sources to the crate test harness and exposed only sanitized errors.

### Forwarding client TLS mechanics

- Source repository: `acl-proxy`
- Source commit: `f8f248ff7367472a00b9207513f78192e2578039`
- Original paths: client configuration in `src/tls.rs` and origin/parent TLS
  activation and ALPN enforcement in `src/egress.rs`
- Destination: `crates/http-access-runtime/src/forwarding_tls.rs`
- License: MIT
- Phase: P10
- Material changes: rebuilt the private client on Rustls 0.23 and
  Tokio-Rustls 0.26; replaced product config and file paths with exact neutral
  protocol, route, trust, and snapshot-root inputs; consume bounded canonical
  system roots supplied through the immutable snapshot without host I/O;
  retain exact H1/H2 ALPN, DNS/IP SNI, custom-only,
  system-plus-custom, and insecure proof-of-key semantics; expose no TLS or I/O
  implementation type publicly.

### Forwarding HTTP executor and body mechanics

- Source repository: `acl-proxy`
- Source commit: `f8f248ff7367472a00b9207513f78192e2578039`
- Original paths: ordinary and upgrade transport in `src/proxy/forward.rs`,
  request-body adaptation in `src/proxy/standalone_body.rs`, credential final
  publication in `src/credential_resolver.rs`, and generation dispatch in
  `src/proxy/forwarding_executor.rs`
- Destinations: `crates/http-access-runtime/src/forwarding_credentials.rs`,
  `forwarding_executor.rs`, `forwarding_request.rs`,
  `forwarding_resources.rs`, and `forwarding_response.rs`
- License: MIT
- Phase: P10
- Material changes: replaced product request, capture, pool, logging, and
  downstream-upgrade types with exact neutral plan, observation, admission,
  retention, cancellation, terminal, and handoff contracts; retained private
  direct/parent negotiation, request streaming, response bounds and driver
  ownership, final credential publication, and request-flush-before-101
  enforcement; exposed no Hyper, `http`, Tokio I/O, or Rustls type publicly.

### Managed MITM and inbound TLS

- Source repository: `acl-proxy`
- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`
- Original paths: `src/certs/mod.rs`, the data-plane identity portions of
  `src/tls_identity.rs`, and the data-plane CA, leaf, ALPN, and activation
  behavior in `src/activation/assets.rs`
- Destination: `crates/http-access-mitm/src/`
- License: MIT
- Phase: P11
- Material changes: replaced product configuration and filesystem paths with
  checked signer, identity, storage, and transport-neutral TLS contracts;
  introduced bounded single-flight leaf issuance and exact cache semantics;
  hardened standalone CA and leaf persistence with descriptor-relative
  no-follow custody; retained the frozen 14 certificate and five static
  identity behavior cases; and exposed no private key or concrete I/O type
  through the portable API.

### Upgrade runtime and WebSocket relay

- Source repository: `acl-proxy`
- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`
- Original paths: `src/upgrade/runtime.rs`, `src/upgrade/mod.rs`, and
  `src/proxy/upgrade_relay.rs`
- Destinations: `crates/http-access-runtime/src/upgrade_runtime.rs`,
  `crates/http-access-runtime/src/upgrade_relay.rs`, and private upgrade
  integration in `crates/http-access-runtime/src/http_upgrade.rs`; the neutral
  processing extension is independently authored in `upgrade_message.rs`
- License: MIT
- Phase: P11
- Material changes: replaced product handoff and transport types with bounded
  reservation-owned neutral state; moved the complete joined task lifetime,
  frame parsing, compression, redaction, capture observation, cancellation,
  and shutdown behavior; retained the frozen 44 upgrade-runtime and 19
  relay/WebSocket behavior cases; and deleted the product relay engine. The
  neutral extension adds generation-bound complete logical-message processing,
  passive server observation, client allow/deny/synthesis, explicit failure
  policy, and bounded ordered downstream synthesis. The independently authored
  passive capture extension reports per-direction deflate context/window facts
  and message-start sequences while leaving encoded capture decoding and its
  admission in the product; active compression restrictions are unchanged.
  Independently authored Connect/SSE passive tap extensions replace single-item
  queues with projected, admitted burst queues and validate source bounds before
  retention without changing active forwarding or processing budgets. The
  independently authored `sse_response/content_decoding.rs` extension uses the
  existing pinned flate2 dependency for bounded passive gzip normalization,
  including member integrity and decoded publication accounting; no new
  dependency or upstream code import is introduced.

### Listener, serving, and concrete HTTP ownership

- Source repository: `acl-proxy`
- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`
- Original paths: `src/proxy/ingress.rs`, `src/http1/ingress.rs`,
  `src/proxy/authority.rs`, the neutral portions of `src/proxy/facts.rs` and
  `src/proxy/headers.rs`, `src/proxy/raw_h2_conformance.rs`, the data-plane
  portion of `src/tls_identity.rs`, and the protocol-serving portion of
  `src/activation/listeners.rs`
- Destinations: `crates/http-access-runtime/src/listener.rs`,
  `http_serving.rs`, `http_upgrade.rs`, `connection_transport.rs`,
  `standalone_boundary.rs`, `standalone_body.rs`, `concrete_http/`,
  `http1/ingress.rs`, and their private supporting modules
- License: MIT
- Phase: P11
- Material changes: moved the sole H1, H2, CONNECT, MITM, response, upgrade,
  and WebSocket protocol engine behind versionless neutral listener inputs;
  retained product socket binding and original-destination OS adaptation;
  made listener-first shutdown and every connection task joined; and deleted
  the duplicate product protocol owners at the atomic C05 cutover.

### Patched Hyper HTTP engine

- Source repository: Hyper crates.io release archive
- Source version: 1.10.1
- Source archive SHA-256:
  `55281c53a1894c864990125767da440a4e630446785086f52523b20033b74498`
- Destination: `third_party/hyper/`
- License: MIT
- Phase: P13
- Material changes: replaced the prior 0.14.32 tree with the exact 1.10.1
  release and retained only seven reviewed behavior groups: legal
  representation `Content-Length` on bodyless 304 responses, stream-local
  `RST_STREAM(CANCEL)` when an unfinished HTTP/2 server stream is dropped, and
  dynamically bounded, globally ordered HTTP/1 response-trailer ingestion and
  publication, plus declared-length HTTP/2 response completion backpressure
  that releases its one-byte capacity probe before polling EOF or trailers,
  and busy HTTP/1 server read polling that preserves graceful half-close EOF
  while terminating unfinished responses after a transport read error, and a
  Runtime-owned response-head publication acknowledgement at the exact first
  successful HTTP/1 head write or accepted HTTP/2 HEADERS boundary, and a
  direction-neutral marked-body acknowledgement that uses exact HTTP/1 queue
  writes and terminal byte boundaries without letting terminal arming cross
  the HTTP/1 head fence, plus h2 DATA/trailer acceptance and successful codec
  flush completion without changing ordinary body buffering.
  The ordered-trailer integration adds opaque validated storage, a scatter
  encoder, and an intentional server response-body trait bound. This is the
  single private shared client/server Hyper package.

### Patched h2 transport acknowledgements

- Source repository: h2 crates.io release archive
- Source version: 0.4.16
- Source archive SHA-256:
  `a9f37a958b41b3b19ee2707c06439c0e9e547e847223eb791ecb0cb821c65e27`
- Destination: `third_party/h2/`
- License: MIT
- Phase: M8 response/request stream activation
- Material changes: one doc-hidden, direction-neutral marked-send seam retains
  only selected DATA through codec flush and tracks terminal trailers or empty
  end-of-stream DATA through complete frame flush, reports h2 scheduling
  acceptance separately from successful transport completion after the
  applicable `poll_flush`, isolates callback panics, reports reset and I/O
  failure, and preserves upstream thresholds for unmarked traffic. The exact
  archive's `.cargo_vcs_info.json` and `Cargo.lock` are retained.

### Bounded HTTP/1 parser core

- Source repository: `acl-proxy`
- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`
- Original paths: `src/http1/store.rs`, `src/http1/framing.rs`, and
  `src/http1/head.rs`
- Destination: `crates/http-access-runtime/src/http1/`
- License: MIT
- Phase: P11
- Material changes: exposed a documented versionless qualified facade with
  private implementation modules and message-head fields; removed ingress-only
  metadata; replaced unsafe fallible box initialization with safe fallible
  allocator-api2 vector initialization; restricted development helpers to
  non-leaking capacity, append, zeroization, movement, and storage-state
  observations; retained all 28 parser tests and exact protocol bounds.

### Downstream response and HTTP/2 stream cancellation

- Source repository: `acl-proxy`
- Source commit: `f6639bc144b54dc901bf4b7f6d688371cd8c1603`
- Original paths: downstream body adaptation in `src/proxy/ingress.rs` and
  `src/proxy/h2_stream_cancellation.rs`
- Destinations: `crates/http-access-runtime/src/downstream_response.rs` and
  `h2_stream_cancellation.rs`
- License: MIT
- Phase: P11
- Material changes: replaced product response, observation, header, and abort
  types with neutral `RuntimeResponse`, `ForwardingResponse`, checked header
  conversion, opaque sidecar retention, and `ForwardingDownstreamAbort`;
  retained exact HTTP/1 content-length validation, final-chunk withholding,
  trailer drain, HTTP/2 trailer delivery, and stream-local cancellation; added
  an owning coordinator that joins every HTTP/2 stream task at shutdown instead
  of detaching stream tasks.

## Independently Authored Bootstrap

The P02 workspace manifests, policy documents, empty crate roots, consumer
fixture, and repository checks were authored for this repository and contain no
copied product implementation.

The later `access-async-contracts`, `access-identity`, `access-flow`,
`access-flow-conformance`, `access-flow-relay`, `access-flow-tls`,
`access-flow-unix`, `access-rpc-framing`, `access-tls-trust`, and its private
`access-tls-trust-windows` platform helper were authored for this repository
under the Access Flow and shared TLS trust programs. Product configuration and
lifecycle adapters remain in their product repositories.

The opaque TCP extension's checked destination-port policy and forwarding
module in `crates/access-flow/src/forwarding.rs` were independently authored in
this repository. They reuse the existing Tokio dependency for bounded stream
I/O and timers; no product code or new third-party dependency was introduced.

## Independently Authored Product-Neutral Contracts

These contracts were designed and implemented in this repository. The named
product commits and paths are immutable behavior-oracle lineage, not claims
that their source was mechanically copied.

### Product-neutral ordered ACL contract

- Classification: independently authored
- Implementation commit: `4ff84f17a0a9c2e89f6973f99fc62ba8c0362f88`
- Product behavior oracle repository: `acl-proxy`
- Product behavior oracle commit: `71ac9467e4653c0f7c1ac12f2b001c82d1a2c41e`
- Product behavior oracle paths: `src/policy/snapshot.rs` and the policy
  compilation and evaluation cases in `src/config/compiler.rs`
- Destination: `crates/http-access-policy-acl/`
- License: MIT
- Phase: P05 contract implementation; P08 sole-owner cutover
- Material changes: introduced a product-neutral checked evaluator with opaque
  action references, branded snapshots and cursors, transactional delegate
  effects, bounded canonical predicates, and shared conformance fixtures.
  Product rule compilation remains an adapter; the former product evaluator
  and its duplicate test adapter were deleted at the P08 cutover.

### Product-neutral credential material contract

- Classification: independently authored
- Implementation commit: `7f79dbce0f35d0dc00f3a8bda5b26c3f8139a4a6`
- Product behavior oracle repository: `acl-proxy`
- Product behavior oracle commit: `a0d728ad5df27979aa096113579343f354adb880`
- Product behavior oracle paths: `src/credentials.rs`,
  `src/runtime/generation.rs`, `src/standalone.rs`,
  `src/standalone_provider_result.rs`, `src/authorization/protocol.rs`, and
  `src/authorization/snapshot.rs`
- Destination: `crates/credential-core/`
- License: MIT
- Phase: P09
- Material changes: introduced the versionless transport-neutral
  credential material, resolver, staging, rendering, resource, lifecycle, and
  managed redemption contracts with non-cloneable, non-serializable,
  zeroizing secret ownership. Product environment, file, provider, and final
  HTTP conversion adapters remain outside the shared semantic contract.

### Remote Access Flow TLS/TCP adapter

- Source: independently authored in this repository
- Destination: `crates/access-flow-tls/src/adapter.rs`
- External foundations: Rustls 0.23.46 and Tokio-Rustls 0.26.4
- License: MIT
- Phase: remote TLS/TCP Access Flow RT02
- Material changes: added one TLS 1.3-only full-handshake client/server
  adapter, exact Access Flow ALPN, standard WebPKI server authentication,
  bounded ordered DNS and sequential TCP setup, prebound-listener admission,
  source abuse control, sanitized lifecycle counters, and close-notify
  truncation classification. Concrete TLS types remain private.

### Shared TLS client trust

- Source: independently authored in this repository
- Destinations: `crates/access-tls-trust/` and its private
  `crates/access-tls-trust/platform-windows/` implementation helper
- External foundations: Rustls 0.23.46, Rustls Native Certs 0.8.3, Rustix
  1.1.6, PEM RFC 7468 1.0.0, and Windows Sys 0.61.2
- License: MIT
- Phase: shared TLS client trust T01
- Material changes: added bounded product-neutral TLS client trust authoring,
  source acquisition, validation, generation binding, projections, native and
  custom trust preparation, and deterministic conformance fixtures. The sole
  concrete activation seam accepts Rustls's verifier-stage client builder and
  returns its client-certificate-stage builder. It exposes no raw roots,
  verifier implementation, crypto provider, filesystem handle, or platform
  source type.

## Shared Crate Origin Coverage

This inventory classifies every shared crate consumed directly by the product
or its shipped relay. Repository gates require the exact complete set.

- `crates/access-async-contracts`: independently authored Access Flow foundation
- `crates/access-execution-context`: independently authored Access Flow foundation
- `crates/access-flow`: independently authored Access Flow foundation
- `crates/access-flow-conformance`: independently authored Access Flow foundation
- `crates/access-flow-relay`: independently authored Access Flow foundation
- `crates/access-flow-tls`: independently authored Access Flow foundation
- `crates/access-flow-unix`: independently authored Access Flow foundation
- `crates/access-identity`: independently authored Access Flow foundation
- `crates/access-processor-conformance`: independently authored product-neutral processor exercisers
- `crates/access-processor-protocol`: independently authored product-neutral processor contract
- `crates/access-processor-sdk`: independently authored product-neutral processor foundation
- `crates/access-rpc-framing`: independently authored Access Flow foundation
- `crates/access-rpc-session`: independently authored product-neutral receiver foundation
- `crates/access-tls-trust`: independently authored product-neutral contract
- `crates/access-tls-trust/platform-windows`: independently authored private platform helper
- `crates/credential-core`: independently authored product-neutral contract
- `crates/http-access-conformance`: moved and normalized conformance inputs
- `crates/http-access-mitm`: moved and redesigned product behavior
- `crates/http-access-policy-acl`: independently authored product-neutral contract
- `crates/http-access-redaction`: moved and redesigned product behavior
- `crates/http-access-runtime`: mixed moved behavior and independently authored contracts
- `crates/http-access-types`: independently authored product-neutral contracts
- `crates/http-access-url`: moved and redesigned product behavior

## Third-Party Source

The workspace vendors [Hyper 1.10.1](third_party/hyper/ACCESS_RUNTIME_PATCH.md)
and [h2 0.4.16](third_party/h2/ACCESS_RUNTIME_PATCH.md). Each patch record
describes the changes to the upstream source. Both upstream MIT licenses
are retained with [Hyper](third_party/hyper/LICENSE) and [h2](third_party/h2/LICENSE).
See [third-party notices](THIRD_PARTY_NOTICES) for dependency attributions.

## Explicit-proxy Basic identity

- New Runtime implementation; no source was moved from another repository.
- `http-access-runtime` now uses the existing workspace `base64` 0.22.1 dependency
  in production for bounded Basic credential decoding (previously test-only in
  this crate). Its MIT OR Apache-2.0 notice is already listed in
  `THIRD_PARTY_NOTICES`; no additional third-party code or notice was introduced.

## Scoped receiver applicability extension

The semantic v2 applicability DTOs, immutable scope negotiation, conditional
coverage validation, bounded invocation context, and SDK result builders were
independently authored in `access-processor-protocol` and
`access-processor-sdk` for the receiver applicability addendum. Conformance
vectors, schemas and reference declarations were revised to the same end-state
contract. No product parser implementation was moved and no dependency or
third-party notice obligation was added.

The conditional HTTP gate adds independently authored fresh-body replay
promotion in `http-access-runtime`, with no-poll, exclusive-body-owner and
allocation-history guards. Existing external storage charging and deadlines
remain authoritative; no dependency or notice obligation was added.

The ordinary HTTP request publication callback attachment and bounded pairing
with active HTTP unit callbacks were implemented locally in `http-access-runtime`.
They reuse the existing checked forwarding transport handoff and introduce no
third-party code or dependencies. Focused tests cover source-independent handoff,
connection failure, duplicate rejection, drop, expiry, and paired outcomes.

The effective-upstream request-phase observation allowance was implemented locally
in `access-processor-protocol`, preserving checked projection revision, stream
identity, sequence and provenance validation. It adds no dependency or wire shape.

Binding-qualified observation sequence tracking and receiver ordering were
implemented locally in the protocol and SDK crates, with interleaving, completion,
integrity isolation, and blocked-sibling regressions. This adds no wire fields,
third-party code, or dependencies; the Rust SequenceKey variants gain binding IDs.

The independent four-slot WebSocket source/effective observation bindings and
fixed-pair relay mechanics were implemented locally in http-access-runtime.
They preserve each existing per-view admission lease and transport publication
boundary; no dependency or third-party code was added.

## Bounded finite Zstandard entities

The finite entity decoder adds original Runtime orchestration over pinned
`zstd 0.13.4` / `zstd-safe 7.4.0` / `zstd-sys 2.1.2+zstd.1.5.7` (bundled
Zstandard 1.5.7). No upstream decoder source was copied into Runtime. Safe APIs
set the frame-window ceiling before streaming and use the existing body budget,
decoded limits and cancellation contract. The C codec is a newly admitted
private implementation dependency; types do not cross the public boundary.
License obligations are recorded in `THIRD_PARTY_NOTICES`.

## Incremental payload budgets and bounded capacity fallback

The shared payload owners, charge-owning processing revisions, and bounded
HTTP/framed/SSE/WebSocket capacity fallback were implemented locally. No
third-party source was copied. The bounded gzip envelope validator in
`http-access-runtime/src/stream_capacity.rs` uses the existing pinned flate2
inflater and adds a direct dependency on crc32fast 1.5.0 for gzip CRC32 and
header checks. Its MIT OR Apache-2.0 licensing is recorded in
`THIRD_PARTY_NOTICES`; Cargo.lock records the exact registry checksum.

## Asserted-subject HTTP identity

The checked subject names, private assertion evidence and fresh security
generation in `crates/access-identity/src/asserted_subject.rs` were independently
authored in this repository under its MIT license. No source was moved from a
product or another repository. The HTTP admission, lifetime, trailer-protection,
request-binding v4 and conformance extensions were likewise implemented locally
in the existing shared crates.

The implementation reuses the already-pinned `rand` dependency for security
generation and `sha2` for request binding. The new direct dependency from
`http-access-conformance` to this repository's `access-async-contracts` constructs
bounded fixture lifetimes; it introduces no registry package or copied code.
Existing third-party notices remain applicable, with no new external license
obligation.

## Rust 1.99.1 toolchain and RustSec dependency update

The supported-toolchain check, the explicit standalone CA and server-leaf
certificate profiles in `crates/http-access-mitm/src/standalone.rs`, the
exact-time-encoding certificate parsing profiles in `http-access-mitm` and
`access-flow-tls`, and the updated test-certificate fixtures were written in
this repository under its MIT license. No third-party source was copied.

The update moves the pinned Rustls, Rustls WebPKI, Tokio, Zstandard wrapper,
and RustCrypto (P256, X.509 Cert, SHA2, HMAC, PEM RFC 7468) dependencies and
Rand to the versions listed in `THIRD_PARTY_NOTICES` to clear RustSec
advisories. Their licenses are unchanged except the zstd, zstd-safe, and
zstd-sys wrapper crates, which are BSD-3-Clause from zstd 0.13.4, zstd-safe
7.4.0, and zstd-sys 2.1.2; that license text is reproduced in
`THIRD_PARTY_NOTICES`. Cargo.lock records every resolved registry checksum.
