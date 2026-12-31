#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
HARNESS="$ROOT/fixtures/consumer-harness"
MANIFEST="$HARNESS/Cargo.toml"
METADATA=$(mktemp "${TMPDIR:-/tmp}/consumer-harness-metadata.XXXXXX")
FEATURES=$(mktemp "${TMPDIR:-/tmp}/consumer-harness-features.XXXXXX")
TEST_LISTS=$(mktemp -d "${TMPDIR:-/tmp}/consumer-harness-tests.XXXXXX")
cleanup() {
    rm -f -- "$METADATA" "$FEATURES"
    rm -rf -- "$TEST_LISTS"
}
trap cleanup EXIT INT TERM

cd "$ROOT"
[[ -f $MANIFEST ]] || {
    printf 'consumer harness manifest is missing: %s\n' "$MANIFEST" >&2
    exit 1
}
[[ -f $HARNESS/Cargo.lock ]] || {
    printf 'consumer harness lock file is missing: %s\n' "$HARNESS/Cargo.lock" >&2
    exit 1
}

cargo metadata --format-version 1 --locked --manifest-path "$MANIFEST" >"$METADATA"
cargo tree --manifest-path "$MANIFEST" --locked \
    -p access-runtime-consumer-managed -e features >"$FEATURES"
scripts/validate-consumer-harness.py \
    --metadata "$METADATA" \
    --managed-features "$FEATURES" \
    --repository "$ROOT" \
    --fixture "$HARNESS"

check_inventory() {
    local package=$1 target=$2
    shift 2
    local inventory="$TEST_LISTS/$target"
    cargo test --locked --manifest-path "$MANIFEST" \
        -p "$package" --test "$target" -- --list >"$inventory"
    local case_id
    for case_id in "$@"; do
        if ! grep -Fxq -- "$case_id: test" "$inventory"; then
            printf 'consumer harness test is missing or unannotated: %s/%s/%s\n' \
                "$package" "$target" "$case_id" >&2
            exit 1
        fi
    done
    local count
    count=$(grep -Ec ': test$' "$inventory" || true)
    if ((count != $#)); then
        printf 'consumer harness test inventory has unexpected size: %s/%s: %d\n' \
            "$package" "$target" "$count" >&2
        exit 1
    fi
}

check_inventory access-runtime-consumer-managed managed_embedding \
    allow_uses_real_managed_session_and_releases_for_rebind \
    managed_authority_latency_does_not_age_http_handshake_timeout \
    managed_cancellation_commits_cancelled_without_origin_write \
    managed_absolute_deadline_commits_failed_without_origin_write \
    managed_redemption_failure_closes_origin_before_failed_terminal \
    managed_lease_revocation_closes_origin_before_failed_terminal \
    deny_never_accepts_origin_and_rebinds \
    managed_started_audit_failure_precedes_resolution_and_redemption \
    managed_durable_audit_ledger_reconciles_ambiguous_rows \
    managed_reused_handle_is_rejected_after_tls_before_origin_write \
    managed_absolute_lease_expiry_closes_origin_once
check_inventory access-runtime-consumer-managed process_signer \
    managed_signer_process_round_trip_transfers_no_ca_private_key
check_inventory access-runtime-consumer-standalone standalone_embedding \
    remote_access_flow_consumer_executes_request_with_non_source_binding_sentinel \
    standalone_explicit_http_forwards \
    standalone_connect_mitm_forwards_and_injects_secret_privately \
    standalone_deny_precedes_dns_and_credential_resolution \
    standalone_shutdown_joins_and_releases_listener \
    standalone_origin_failure_after_secret_injection_is_sanitized

cargo run --locked --manifest-path "$MANIFEST" \
    -p access-runtime-consumer-surface \
    --bin access-runtime-consumer-surface
cargo test --locked --manifest-path "$MANIFEST" \
    -p access-runtime-consumer-managed --test managed_embedding
cargo test --locked --manifest-path "$MANIFEST" \
    -p access-runtime-consumer-managed --test process_signer
cargo test --locked --manifest-path "$MANIFEST" \
    -p access-runtime-consumer-standalone --test standalone_embedding

printf 'independent consumer harness passed\n'
