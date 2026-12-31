# Contributing to Access Runtime

Start with the [crate map and dependency rules](docs/crates.md) and the
[contract you are changing](docs/README.md). Keep application configuration
and authority in the caller. Runtime builds independently. When testing an
application, preserve its sibling layout and exact source pins.

## Prepare a change

- Work from a clean checkout at a known commit. Keep one contract per change
  where possible. Read [verification prerequisites](docs/verification.md#prerequisites)
  for the pinned Rust toolchain, cross targets and policy tools.
- Document the current behavior on its topic page. Update examples, contract
  tests and the [independent consumer](docs/embedding.md#run-the-reference-consumer)
  where applicable. Review [API baselines](docs/verification.md#api-and-target-coverage)
  for public changes.
- Record new or moved source in [provenance](PROVENANCE.md) and keep
  [notices](THIRD_PARTY_NOTICES) current. Review licenses, sources, advisories
  and supported targets when dependencies change.
- Exclude credentials, private keys, production captures, databases, absolute
  sibling paths, `file://` dependencies and mutable Git dependencies.
  [Report suspected security issues privately](SECURITY.md).

## Check and submit

Follow the [verification steps](docs/verification.md), including the three
connected advisory checks. Before committing, run both gates from the root.

```bash
scripts/gate-r.sh
scripts/check-repository.sh
```

Describe the change, any downstream impact, commands run and coverage
limits in the PR. Link its actual number from [Unreleased](CHANGELOG.md#unreleased)
following the [release note rules](scripts/release-tools/README.md#write-release-notes).
Keep released notes intact. Verify the [clean PR head](RELEASE.md#local-candidate)
with its full base commit and PR number before review completes.
