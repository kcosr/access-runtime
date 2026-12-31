# Embed Access Runtime

[Documentation](README.md) · [Crate map](crates.md) · [Verification](verification.md)

## Select a source revision

The [workspace](../Cargo.toml) contains library crates with registry publication
disabled. Keep `access-runtime/` beside the consuming workspace. If your
application has a `DEPENDENCIES.toml`, use the exact commit and root tree it
records. From the application directory, compare both values with

```sh
git -C ../access-runtime rev-parse HEAD 'HEAD^{tree}'
git -C ../access-runtime status --short
```

Use a clean checkout. A version alone cannot identify the reviewed tree. Match
each path dependency to the exact `[workspace.package]` version with `=`. The
example uses Python 3.11+ to read this version. Use the Rust toolchain selected
in [`rust-toolchain.toml`](../rust-toolchain.toml). It applies automatically
inside Runtime, so the sibling examples select it explicitly.

## Normalize a URL

Start outside any Cargo workspace, in the directory containing
`access-runtime/`. Use a fresh directory name for the example. If the pinned
toolchain is missing, run `rustup toolchain install --profile minimal` from the
Runtime root first.

```sh
cargo +1.99.1 new --bin --vcs none url-check
cd url-check
version=$(python3 -c 'import tomllib; print(tomllib.load(open("../access-runtime/Cargo.toml", "rb"))["workspace"]["package"]["version"])')
: "${version:?Unable to read the Runtime version}"
cat >> Cargo.toml <<EOF
http-access-url = { path = "../access-runtime/crates/http-access-url", version = "=$version" }
EOF
```

Replace `src/main.rs` with this program.

```rust
use http_access_url::canonicalize_http_url;

fn main() {
    let url = canonicalize_http_url("https://EXAMPLE.com:443/%7eme").unwrap();
    assert_eq!(url.as_str(), "https://example.com/~me");
    println!("{}", url.as_str());
}
```

Create the lockfile and run the example.

```sh
cargo +1.99.1 generate-lockfile
cargo +1.99.1 run --locked
```

The program prints `https://example.com/~me`. The fixed input makes the
assertion reproducible. Handle `UrlError` explicitly for external input.

## Add HTTP forwarding

For `http-access-runtime`, put the dependency in the consuming package and
**both patches in the consuming workspace root**. Cargo ignores patches in
dependencies. The URL example alone does not need these patches. Building
the HTTP runtime also requires a native C compiler for `ring` and `zstd-sys`.

To extend the single-package example, stay in `url-check/` in the same shell.
Append the dependency under `[dependencies]` and add the patch table.
`cargo check` updates the application lockfile.

```sh
: "${version:?Run the URL example first in this shell}"
cat >> Cargo.toml <<EOF
http-access-runtime = { path = "../access-runtime/crates/http-access-runtime", version = "=$version" }

[patch.crates-io]
h2 = { path = "../access-runtime/third_party/h2" }
hyper = { path = "../access-runtime/third_party/hyper" }
EOF
cargo +1.99.1 check
cargo +1.99.1 tree --locked -p http-access-runtime
```

Adjust paths relative to the manifest containing each entry. The local
[Hyper](../third_party/hyper/ACCESS_RUNTIME_PATCH.md) and
[h2](../third_party/h2/ACCESS_RUNTIME_PATCH.md) changes supply transport
acknowledgements used by the runtime. In the dependency tree, both crates must
resolve to the sibling's `third_party/` paths. Review and commit the application
lockfile. Keep the Runtime lockfiles intact.

Leave `dev-harness`, `test-support` and `conformance-fixtures` for tests. For a
processor over caller-owned streams, start with the
[SDK](processors.md#rust-sdk). That path does not require the HTTP patches.

## Choose an execution profile

Use **standalone** only when you trust the process and its configuration.
Compile application policy into checked types, prepare credentials and trust,
and supply the request factory and lifecycle. See the
[standalone consumer](../fixtures/consumer-harness/standalone/tests/standalone_embedding.rs)
for explicit HTTP, CONNECT interception, Access Flow and denial before DNS.

For **managed** execution, `HostEnforcer` requires the host to supply workload
identity, policy, credential, network, audit and key-custody authorities.
Constructing it does not isolate a container. Follow the
[managed consumer](../fixtures/consumer-harness/managed/tests/managed_embedding.rs)
and
[process signer](../fixtures/consumer-harness/managed/tests/process_signer.rs)
for lease, cancellation, audit and signing behavior.

## Run the reference consumer

From the Runtime root on Linux with the
[build prerequisites](verification.md#prerequisites), run

```sh
scripts/check-consumer-harness.sh
```

This builds an [independent workspace](../fixtures/consumer-harness/README.md)
with its own lockfile, runs a
[public API consumer](../fixtures/consumer-harness/surface/src/main.rs) and
tests both profiles and the process signer. It uses local fixtures and sockets.
Expect `independent consumer harness passed`.
