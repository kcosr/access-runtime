# Access Runtime Repository Instructions

This repository owns product-neutral access contracts and mechanics.

1. Prefer end-state APIs and remove obsolete shapes; do not add compatibility
   aliases or parallel versioned implementations unless explicitly required.
2. Preserve the dependency direction in [the crate map](docs/crates.md#dependency-direction).
   Shared crates must never depend on product repositories or product
   configuration types.
3. Keep public semantic APIs transport-neutral. Do not expose Hyper, Axum,
   Reqwest, or `http` crate types from public contracts. The shared TLS client
   trust private-activation API may accept the minimum workspace-pinned Rustls
   builder/provider types needed by sibling Runtime adapters; it must not expose
   roots or verifier internals.
   Keep Tokio byte-stream traits confined to Access Flow (including its HTTP
   entry point), relay, Unix, TLS, RPC and processor I/O contracts. Preserve
   the existing adapter socket and processor deadline boundaries in
   [the crate map](docs/crates.md#public-boundaries).
   Do not expose a Tokio runtime or executor handle.
4. Supported scope includes neutral HTTP request facts, URL and authority
   normalization, ACL policy mechanics, credential and redaction mechanics,
   TLS interception (MITM) mechanics, the bounded HTTP/WebSocket forwarding
   runtime, and the other crates in [the crate map](docs/crates.md). It also includes
   checked Access Flow identity and execution context,
   Unix and TLS/TCP adapters, shared TLS client trust, product-neutral receiver
   processing, and origin-ingress/backend-transport contracts. TCP mechanics
   include checked destination-port selection, bounded opaque forwarding, and
   transparent HTTP/HTTPS destination/request-port reconciliation. Product TCP
   listener authoring, flow policy, network interception and redirection
   remain product-owned.
   Origin scope includes stable named-endpoint route identity, independent
   endpoint HTTP/HTTPS transport, checked credential transport requirements,
   origin HTTP/HTTPS listener and request-target contracts, bounded static TLS
   certificate selection, and reusable request-scoped identity mechanics. It
   does not include product URL rules, product listener/config authoring,
   per-host policy, dynamic certificate management, or application/browser
   policy. Receiver scope includes channel-neutral multiplexed session framing,
   strict receiver DTOs/conformance, a caller-stream server SDK, and neutral
   bounded HTTP/WebSocket authorization/observation/synthesis seams, and v2
   receiver applicability scopes with immutable parser manifests, conditional
   coverage, and per-unit classification. Vendor recognition and exclusion
   policy remain receiver-owned. Unix listener policy, vendor payload parsing,
   broker integrations, product configuration, management, UI, persistence,
   client TLS identity, credential RPC, DNS, UDP, raw TCP product listeners,
   and no-NAT work remain forbidden.
5. Build and test only with the toolchain selected by `rust-toolchain.toml`
   (Rust 1.99.1). Owned manifests and `clippy.toml` declare its major.minor
   `rust-version`; change them together through a reviewed toolchain update.
6. Update `PROVENANCE.md` and `THIRD_PARTY_NOTICES` whenever code is moved or a
   dependency introduces a notice obligation.
7. Run `scripts/gate-r.sh` and `scripts/check-repository.sh` before committing.
8. Follow the task's authorization for pushes, pull requests, and merges.
   Merge only after the required gates pass and review completes. Tagging
   requires explicit owner authorization. Follow `RELEASE.md`.

## Documentation

Keep the [overview](README.md) short. Update the relevant
[contract page](docs/README.md), examples and fixtures with the implementation.
When moving a contract, check links, the documentation gate and its mutation
tests. Record changes and upgrade guidance in the changelog.

## Release review

Use the [release checks](scripts/release-tools/README.md) with
`product=access-runtime`. Update `CHANGELOG.md` with the PR link, retain
released notes, and refresh `scripts/release-tools` only as a reviewed
snapshot. Record the exact head, merge, commands and results. Run checks
on fresh sources before generating any build output. Require the same
checks on the selected merge. Release approval is separate from merging.
