#!/usr/bin/env bash

ensure_external_cargo_target() {
    if [[ -n ${CARGO_TARGET_DIR:-} ]]; then
        return
    fi

    local build_root
    build_root=${ACCESS_RUNTIME_BUILD_ROOT:-${XDG_CACHE_HOME:-"$HOME/.cache"}/access-runtime}
    mkdir -p "$build_root"
    CARGO_TARGET_DIR=$(mktemp -d "$build_root/repository-check.XXXXXX")
    export CARGO_TARGET_DIR
    ACCESS_RUNTIME_OWNED_CARGO_TARGET_DIR=$CARGO_TARGET_DIR
    trap 'rm -rf -- "$ACCESS_RUNTIME_OWNED_CARGO_TARGET_DIR"' EXIT
}
