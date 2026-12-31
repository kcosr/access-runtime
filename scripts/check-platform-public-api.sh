#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
CHECKER_MANIFEST=${PIPELINE_OWNERSHIP_CHECK_MANIFEST:-"$ROOT/Cargo.toml"}
source "$ROOT/scripts/lib/external-cargo-target.sh"
ensure_external_cargo_target

cargo run --quiet --locked \
    --manifest-path "$CHECKER_MANIFEST" \
    -p pipeline-ownership-check -- platform-api "$ROOT" platform-public-api.txt
