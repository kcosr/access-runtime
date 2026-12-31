# Releasing Access Runtime

## Local candidate

A candidate is a specific source commit and tree. Supply an independent
Git checkout or clean developer worktree. No product checkout is needed.
Set up the [verification tools](docs/verification.md#prerequisites) first.
Run from the root before generating outputs. For PR review, add
`--base "$base" --pr "$pr"` to the changelog command using the full base
commit and actual PR number. Without those arguments it checks structure.

```bash
unset CARGO_TARGET_DIR
python3 -I -B scripts/release-tools/verify.py --product access-runtime
python3 -I -B scripts/release-tools/changelog.py --product access-runtime
python3 -I -B scripts/release-tools/notices.py --product access-runtime
cargo audit --deny warnings
cargo audit --no-fetch --deny warnings --file fixtures/consumer-harness/Cargo.lock
cargo audit --no-fetch --deny warnings --file scripts/tests/fixtures/hyper/Cargo.lock
scripts/gate-r.sh
scripts/check-repository.sh
```

Record commit and tree IDs, tool versions, locked graphs, license and
advisory results, API baselines and checksums. Include the independent
consumer harness. Run applicable integration tests against freshly built
consumers at their exact revisions. Report missing checks by platform.
Compilation alone does not qualify a target.

## Reviewed source release

Use `[workspace.package].version` in `Cargo.toml` for all owned members.
Use the [release preparation tools](scripts/release-tools/README.md)
on a clean branch from the current main. Review the exact workspace
requirements, the independent harness requirements, both affected
lockfiles and the frozen changelog. Keep the harness package versions
and upstream fork versions and locks separate. Commit through a PR
and check both the reviewed head and the merge commit.

Supply consuming applications with the exact selected merge commit
and tree. After checking the consumers and obtaining owner authorization,
create an annotated `v<version>` tag on that merge. Its version must
match the workspace version and the dated section in `CHANGELOG.md`.
Use `vX.Y.Z-rc.N` for a release candidate.

All owned crates have registry publication disabled. A local candidate,
a merged PR and an authorized source release each leave that guard in
place. Do not publish crates to a registry.
