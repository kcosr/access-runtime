# Verify a change

[Documentation](README.md) · [Contributing](../CONTRIBUTING.md) · [Release procedure](../RELEASE.md)

## Prerequisites

Run commands from the repository root. The full policy suite uses Linux x86_64,
Git, Bash, GNU utilities, ripgrep, Python 3.11+, rustup and a native C build
toolchain. The sampler test uses Linux `/proc` and `pidfd_open`. Some tests need
loopback and Unix sockets and child processes. Use a short writable temporary
path for Unix sockets.

[`rust-toolchain.toml`](../rust-toolchain.toml) selects Rust 1.99.1 with rustfmt
and Clippy. [The toolchain check](../scripts/check-supported-toolchain.py)
requires that exact stable compiler and Cargo. Owned manifests and
[Clippy](../clippy.toml) declare 1.99. Nightly is for API and source checks.

```bash
unset CARGO_TARGET_DIR
rustup toolchain install --profile minimal
rustup target add --toolchain 1.99.1 aarch64-apple-darwin x86_64-pc-windows-msvc
rustup toolchain install nightly-2026-07-13 --profile minimal
cargo install cargo-public-api --version 0.52.0 --locked
cargo install cargo-audit --version 0.22.2 --locked
cargo install cargo-deny --version 0.20.2 --locked
```

For the Linux arm64 compile check, add `aarch64-unknown-linux-gnu` with
`rustup target add --toolchain 1.99.1 aarch64-unknown-linux-gnu` and install
`aarch64-linux-gnu-gcc` (the `gcc-aarch64-linux-gnu` package on Ubuntu). The
local Linux x86_64 check adds this target when it finds the compiler. CI
requests both Linux targets explicitly.

## Start with a clean revision

For PR or release verification use a clean, output-free checkout with full
history. Follow the [release checks](../RELEASE.md#local-candidate) before any
build. Run
[source, changelog and notice checks](../scripts/release-tools/README.md#check-a-proposed-change)
with `product=access-runtime`. For a PR supply the full reviewed base commit and
PR number. A structural changelog check alone does not compare the change to its
base.

## Provision advisories

Run the connected checks to refresh RustSec and check for yanked packages. The
second and third commands reuse the freshly fetched database.

```bash
cargo audit --deny warnings
cargo audit --no-fetch --deny warnings --file fixtures/consumer-harness/Cargo.lock
cargo audit --no-fetch --deny warnings --file scripts/tests/fixtures/hyper/Cargo.lock
```

The repository policy script reuses the local database with `--no-fetch` and
`--no-yanked` for all three lockfiles. Other steps may need network access for
missing registry dependencies.

## Before committing

```bash
scripts/gate-r.sh
scripts/check-repository.sh
```

- [Gate R](../scripts/gate-r.sh) checks formatting, all-target and
  all-feature Clippy, the locked workspace build, tests with all features
  and documentation with warnings denied. Run `cargo doc --locked --workspace --no-deps`
  to browse local API docs under `target/doc/`.
- [Repository checks](../scripts/check-repository.sh) cover dependencies,
  advisories, licensing, CI configuration, ownership, provenance, fixtures,
  secrets, public APIs, platform checks and mutation tests. They include
  the [independent consumer](embedding.md#run-the-reference-consumer).
  With `CARGO_TARGET_DIR` unset, the policy driver creates and cleans up
  a temporary build directory. Gate R uses the checkout's `target/`.

For a documentation change, also follow relative links and section anchors and
run the affected examples. The
[contract check](../scripts/check-documentation-contracts.sh) compares the
[routing domain](routing.md#plan-binding) with the normalized Rust constant and
verifies its use in the canonical encoder. Run the focused checks with

```bash
scripts/check-documentation-contracts.sh
scripts/tests/check-documentation-contracts-test.sh
```

## API and target coverage

[`public-api.txt`](../public-api.txt) is the reviewed Linux x86_64 semantic
baseline. [`platform-public-api.txt`](../platform-public-api.txt) separately
records semantic-baseline status for every supported target and conservatively
inventories target-conditioned public syntax across the audited library module
graphs, including syntax in private modules. Those source rows are a drift gate,
not semantic API claims. The semantic baselines for Linux arm64, macOS arm64,
and Windows MSVC x86_64 remain `incomplete-unrun` in that file.

For an intentional public change, review the unified diff from
[the semantic API check](../scripts/check-public-api.sh) for compatibility.
Apply only reviewed additions and removals to the matching crate sections.
Review missing and unreviewed platform rows from
[the platform check](../scripts/check-platform-public-api.sh) before changing
the platform inventory. Re-run both checks. Keep compile coverage and semantic
baseline status separate.

[CI](../.github/workflows/ci.yml) is configured to run Gate R and repository
checks on Linux x86_64, including Linux arm64 compilation, and native
compile-only jobs for macOS arm64 and Windows MSVC x86_64. This matrix describes
configured checks, not results for any particular revision or native runtime
qualification. `scripts/check-access-foundation-cross-targets.sh` checks the
portable Access Flow and receiver-processing foundation crates from Linux for
`aarch64-apple-darwin` and `x86_64-pc-windows-msvc` with
`cargo check --all-targets --all-features`. The TLS adapter requires the
matching native C toolchain. No TLS platform pass follows from the portable
foundation check, and compilation does not establish native runtime behavior.
`scripts/check-supported-targets.sh` checks targets supported by the current
native toolchain. Set `ACCESS_RUNTIME_COMPILE_TARGETS` to an explicit
whitespace-separated host-compatible subset when invoking one matrix leg
directly.

## Transport patch fixtures

Keep both upstream `third_party` lockfiles intact for provenance checks.
`scripts/tests/check-hyper-patches-test.sh` stages a disposable copy with the
local h2 patch and uses `env_logger` for test logging to avoid the unmaintained
`humantime` dependency. The first locked run can download missing crates. The
mutated run is offline and must fail the specific sibling capacity assertion. To
refresh the test lock, reproduce the script's manifest edits in a separate copy
of both forks, generate a fresh lock with `cargo generate-lockfile` in that
Hyper copy and review the diff against
`scripts/tests/fixtures/hyper/Cargo.lock`. Re-run the audits and repository
checks after updating the test lock.

## TLS resource measurement

The [measurement driver](../scripts/measure-access-flow-tls-resources.sh) builds
the
[release example](../crates/access-flow-conformance/examples/tls_resource_measure.rs)
from a clean checkout. It samples idle, handshake, active and drained phases at
0, 32 and 128 channels, three times each. This optional measurement requires
Linux process sampling and GNU time at `/usr/bin/time`. Supply `--output-dir`
and `--cargo-target-dir` with distinct absolute paths to empty directories
outside the repository. Keep the output for the
[analyzer](../scripts/analyze-access-flow-tls-resources.py). The repository gate
tests the sampler and analyzer separately from a full measurement.
