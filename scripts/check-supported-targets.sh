#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

supported_targets=(
    x86_64-unknown-linux-gnu
    aarch64-unknown-linux-gnu
    aarch64-apple-darwin
    x86_64-pc-windows-msvc
)

host=$(rustc -vV | sed -n 's/^host: //p')
case "$host" in
    x86_64-unknown-linux-gnu)
        host_targets=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu)
        ;;
    aarch64-unknown-linux-gnu | aarch64-apple-darwin | x86_64-pc-windows-msvc)
        host_targets=("$host")
        ;;
    *)
        printf 'unsupported compilation host: %s\n' "$host" >&2
        exit 1
        ;;
esac

if [[ -n ${ACCESS_RUNTIME_COMPILE_TARGETS:-} ]]; then
    read -r -a targets <<<"$ACCESS_RUNTIME_COMPILE_TARGETS"
else
    case "$host" in
        x86_64-unknown-linux-gnu)
            targets=(x86_64-unknown-linux-gnu)
            if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
                targets+=(aarch64-unknown-linux-gnu)
            fi
            ;;
        *)
            targets=("$host")
            ;;
    esac
fi

if ((${#targets[@]} == 0)); then
    printf 'no supported compile targets selected\n' >&2
    exit 1
fi

installed=$(rustup target list --installed)
for target in "${targets[@]}"; do
    supported=false
    for candidate in "${supported_targets[@]}"; do
        if [[ $target == "$candidate" ]]; then
            supported=true
            break
        fi
    done
    if [[ $supported != true ]]; then
        printf 'unknown supported compile target: %s\n' "$target" >&2
        exit 1
    fi
    host_supported=false
    for candidate in "${host_targets[@]}"; do
        if [[ $target == "$candidate" ]]; then
            host_supported=true
            break
        fi
    done
    if [[ $host_supported != true ]]; then
        printf 'compile target %s is not supported on host %s\n' "$target" "$host" >&2
        exit 1
    fi
    if [[ $host == x86_64-unknown-linux-gnu \
        && $target == aarch64-unknown-linux-gnu ]] \
        && ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        printf 'required C compiler is not installed for target: %s\n' "$target" >&2
        exit 1
    fi
    if ! grep -Fqx -- "$target" <<<"$installed"; then
        printf 'required Rust target is not installed: %s\n' "$target" >&2
        exit 1
    fi
    cargo check --workspace --all-targets --all-features --locked --target "$target"
    cargo check --manifest-path fixtures/consumer-harness/Cargo.toml --locked \
        -p access-runtime-consumer-surface --target "$target"
done

printf 'supported-target checks passed on %s for: %s\n' \
    "$host" "${targets[*]}"
