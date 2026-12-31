#!/usr/bin/env bash
set -euo pipefail

ROOT=${ACCESS_RUNTIME_DOCUMENTATION_ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}
ROUTING="$ROOT/docs/routing.md"
PLAN="$ROOT/crates/http-access-types/src/plan.rs"
TOOLCHAIN=nightly-2026-07-13
NORMALIZED=$(mktemp "${TMPDIR:-/tmp}/documentation-contract-plan.XXXXXX")
cleanup() {
    rm -f -- "$NORMALIZED"
}
trap cleanup EXIT INT TERM

rustup run "$TOOLCHAIN" rustc --edition=2024 -Zunpretty=normal \
    --crate-type lib "$PLAN" >"$NORMALIZED"

mapfile -t source_domains < <(
    sed -n 's/^const PLAN_BINDING_DOMAIN: &\[u8\] = b"\(access-runtime\/plan-binding\/v[0-9][0-9]*\)\\0";$/\1/p' "$NORMALIZED"
)
mapfile -t documented_domains < <(
    grep -Eo '`access-runtime/plan-binding/v[0-9]+`' "$ROUTING" | tr -d '`'
)
mapfile -t binding_uses < <(
    awk '
        previous_previous == "fn encode_plan(input: &ForwardingPlanInput)" &&
            previous == "    -> Result<CanonicalEncoder, BindingError> {" &&
            $0 == "    let mut encoder = CanonicalEncoder::new(PLAN_BINDING_DOMAIN);" {
                print
            }
        {
            previous_previous = previous
            previous = $0
        }
    ' "$NORMALIZED"
)

if ((${#source_domains[@]} != 1)); then
    printf 'expected exactly one canonical plan-binding domain in %s; found %d\n' \
        "$PLAN" "${#source_domains[@]}" >&2
    exit 1
fi
if ((${#documented_domains[@]} != 1)); then
    printf 'expected exactly one documented plan-binding domain in %s; found %d\n' \
        "$ROUTING" "${#documented_domains[@]}" >&2
    exit 1
fi
if ((${#binding_uses[@]} != 1)); then
    printf 'expected the canonical plan encoder to use PLAN_BINDING_DOMAIN exactly once; found %d uses\n' \
        "${#binding_uses[@]}" >&2
    exit 1
fi
if [[ ${source_domains[0]} != "${documented_domains[0]}" ]]; then
    printf 'documented plan-binding domain %s differs from source domain %s\n' \
        "${documented_domains[0]}" "${source_domains[0]}" >&2
    exit 1
fi

printf 'documentation contracts passed (plan-binding domain %s)\n' "${source_domains[0]}"
