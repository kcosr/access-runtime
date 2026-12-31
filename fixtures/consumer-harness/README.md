# Independent Rust consumer

This separate [Cargo workspace](Cargo.toml) uses exact path requirements,
its own lockfile and both HTTP patches. It exercises public APIs as an
application would. See [embedding](../../docs/embedding.md) for a minimal
example and the [build prerequisites](../../docs/verification.md#prerequisites).

| Start here | What to look for |
| --- | --- |
| [Public surface](surface/src/main.rs) | Construct checked types and connect the public interfaces. |
| [Standalone](standalone/tests/standalone_embedding.rs) | Follow `standalone_explicit_http_forwards` into `start_proxy` and `forwarding_plan`. Compare rejection before lookup, CONNECT and remote Access Flow. |
| [Managed](managed/tests/managed_embedding.rs) | Start with `allow_uses_real_managed_session_and_releases_for_rebind`. Compare cancellation, revocation, expiry and audit failures. |
| [Signer process](managed/tests/process_signer.rs) | See how `child_signer_main` signs without transferring the CA private key. |

From the Runtime repository root, run the complete metadata, feature,
inventory and execution checks with `scripts/check-consumer-harness.sh`.
To run just the standalone HTTP example, use

```sh
cargo test --locked --manifest-path fixtures/consumer-harness/Cargo.toml \
  -p access-runtime-consumer-standalone --test standalone_embedding \
  standalone_explicit_http_forwards
```
