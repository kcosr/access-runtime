# Access Runtime

Access Runtime is a Rust workspace for developers building proxies, gateways
and traffic processors. Use a single crate to normalize a URL or evaluate an
access rule, or embed the HTTP runtime to authenticate, inspect and forward
traffic under explicit resource limits.

The application supplies configuration, policy and identity authorities,
credential sources, storage, management APIs and process lifecycle. These
crates have no product dependencies and are distributed as source.

## Try URL normalization

From the checkout root with rustup and a native linker, run

```sh
cargo test --locked -p http-access-url
```

[The toolchain file](rust-toolchain.toml) selects Rust 1.99.1. The first run
may download Rust components and locked dependencies. The tests cover
canonical spelling, ambiguous targets and authority checks without running
a service. For example, `https://EXAMPLE.com:443/%7eme` becomes
`https://example.com/~me`.

## Use the library

- [Embed a crate](docs/embedding.md) in a sibling workspace. Start with a
  small Rust program, then see the required HTTP transport patches and
  runnable standalone and managed examples.
- [Choose a crate](docs/crates.md) by responsibility and check which
  dependencies it may take.
- [Follow a request](docs/README.md) from ingress and identity through
  routing, content processing, publication and observation.

## Unified processor protocol

A processor can decide what happens to unpublished content
(`content.process`) or observe traffic without delaying it
(`traffic.observe`). Start with the [protocol and Rust SDK](docs/processors.md).
Other implementations can use the [language-neutral conformance corpus](fixtures/access-processor-protocol/README.md).

## Project information

[Contributing](CONTRIBUTING.md) · [Verification](docs/verification.md) ·
[Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Releases](RELEASE.md)

[MIT license](LICENSE) · [Source provenance](PROVENANCE.md) ·
[Third-party notices](THIRD_PARTY_NOTICES)
