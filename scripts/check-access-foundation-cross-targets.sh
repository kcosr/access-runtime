#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if [[ $(uname -s) != Linux ]]; then
    printf 'access foundation cross-target checks require a Linux host\n' >&2
    exit 1
fi

packages=(
    access-async-contracts
    access-execution-context
    access-flow
    access-flow-relay
    access-flow-unix
    access-identity
    access-processor-conformance
    access-processor-protocol
    access-processor-sdk
    access-rpc-framing
    access-rpc-session
)
targets=(
    aarch64-apple-darwin
    x86_64-pc-windows-msvc
)
installed=$(rustup target list --installed)
for target in "${targets[@]}"; do
    if ! grep -Fqx -- "$target" <<<"$installed"; then
        printf 'required foundation cross target is not installed: %s\n' "$target" >&2
        exit 1
    fi
    arguments=()
    for package in "${packages[@]}"; do
        arguments+=(-p "$package")
    done
    cargo check --locked --all-targets --all-features "${arguments[@]}" --target "$target"
done

printf 'access foundation cross-target checks passed: %s\n' "${targets[*]}"
