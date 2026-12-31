#!/usr/bin/env bash
set -euo pipefail

ROOT=${MITM_TEST_INVENTORY_ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}
CHECKER_MANIFEST=${MITM_TEST_INVENTORY_CHECK_MANIFEST:-"$ROOT/Cargo.toml"}
INVENTORY_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/mitm-test-inventory.XXXXXX")
cleanup() {
    rm -rf -- "$INVENTORY_ROOT"
}
trap cleanup EXIT INT TERM

declare -a required_owners=()
declare -a required_cases=()

register_cases() {
    local owner=$1
    shift
    if (($# == 0)); then
        printf 'P11 MITM test owner is vacuous: %s\n' "$owner" >&2
        exit 1
    fi

    local case_id
    for case_id in "$@"; do
        required_owners+=("$owner")
        required_cases+=("$case_id")
    done
}

contracts_owner=crates/http-access-mitm/src/contracts.rs
manager_owner=crates/http-access-mitm/src/manager.rs
standalone_owner=crates/http-access-mitm/src/standalone.rs
storage_owner=crates/http-access-mitm/src/storage.rs
generated_storage_owner=crates/http-access-mitm/src/generated_storage.rs
leaf_storage_owner=crates/http-access-mitm/src/leaf_storage.rs
windows_storage_owner=crates/http-access-mitm/src/storage/windows.rs
managed_process_owner=fixtures/consumer-harness/managed/tests/process_signer.rs
tls_owner=crates/http-access-mitm/src/tls.rs

# C01 neutral contracts and hostile-signer validation.
register_cases "$contracts_owner" \
    managed_constructor_has_no_standalone_storage_or_key_path \
    canonical_sni_dns_and_ip_identity_are_single_source \
    signer_response_rejects_wrong_spki_or_san \
    signer_response_rejects_foreign_issuer_or_ca_identity \
    signer_response_rejects_leaf_ca_constraints_or_key_usage \
    signer_response_rejects_invalid_validity_window \
    signer_response_rejects_oversized_or_reordered_chain \
    signer_response_rejects_replayed_or_late_binding \
    ca_identity_rejects_constraints_criticality_versions_and_redundancy

# C01 bounded issuance, cache, time, and shutdown ownership.
register_cases "$manager_owner" \
    same_host_issuance_is_single_flight \
    different_host_issuance_obeys_exact_concurrency_bound \
    production_managers_share_exact_process_admission \
    process_admission_bounds_calls_and_issuance_across_managers \
    failed_or_cancelled_issuance_is_not_cached \
    panicking_signer_terminalizes_and_removes_each_flight \
    shutdown_joins_issuance_and_rejects_late_completion \
    concurrent_shutdown_callers_wait_for_worker_drop \
    leaf_cache_eviction_and_ca_rotation_are_exact \
    alpn_changes_reuse_leaf_identity \
    managed_identity_cache_never_invokes_storage \
    expired_or_near_expiry_leaf_is_reissued_before_service \
    wall_clock_rollback_clears_cache_and_fails_closed \
    ca_expiry_prevents_leaf_issuance_and_service \
    signer_timeout_and_waiter_limit_fail_before_unbounded_work \
    signer_call_is_cut_off_at_exact_process_cap \
    mitm_limits_reject_zero_and_over_max_values

register_cases "$managed_process_owner" \
    managed_signer_process_round_trip_transfers_no_ca_private_key

# Ten certificate-owner cases moved from the product during C02.
register_cases "$manager_owner" \
    strict_generated_mitm_uses_exact_cache_persistence_and_private_storage \
    strict_files_mitm_uses_exact_material_without_leaf_persistence \
    public_file_authority_persists_recovers_and_rejects_malformed_state
register_cases "$standalone_owner" \
    strict_files_mitm_rejects_missing_and_mismatched_material \
    strict_files_mitm_rejects_non_ca_signing_certificate
register_cases "$storage_owner" \
    strict_files_mitm_rejects_group_readable_private_key
register_cases "$generated_storage_owner" \
    strict_generated_mitm_rejects_partial_existing_ca_state \
    strict_generated_mitm_rejects_a_ca_bundle_on_reuse
register_cases "$leaf_storage_owner" \
    persisted_dynamic_certificates_are_bounded_across_runtime_and_restart \
    persisted_chain_suffix_host_is_counted_and_evictable_after_restart \
    strict_files_mitm_serves_and_persists_the_exact_ordered_ca_chain

# C02 descriptor-relative input handling.
register_cases "$storage_owner" \
    trusted_storage_rejects_parent_and_final_symlinks \
    trusted_storage_rejects_hard_links_and_non_regular_files \
    trusted_storage_rejects_foreign_owner_and_insecure_modes \
    opened_handles_survive_path_swap_without_substitution \
    file_backed_pair_uses_opened_handles_across_different_parents \
    static_identity_uses_hardened_opened_handle_policy \
    external_pem_and_key_profile_limits_fail_before_parse

# C02 generated-CA transaction and recovery handling.
register_cases "$generated_storage_owner" \
    generated_ca_concurrent_processes_publish_one_generation \
    manifest_last_ca_generation_recovers_each_crash_point \
    committed_generation_never_stitches_files \
    lock_file_must_be_private_regular_and_single_link \
    generated_storage_exposes_public_ca_only_through_bounded_api \
    manifest_and_recovery_work_bounds_fail_closed \
    storage_lock_timeout_is_exact_and_nonblocking \
    durability_protocol_uses_required_platform_barriers

# C02 persisted-leaf transaction and recovery handling.
register_cases "$leaf_storage_owner" \
    manifest_last_leaf_persistence_recovers_each_crash_point \
    leaf_manifest_ca_rotation_resets_only_valid_foreign_state \
    malformed_committed_state_never_recovers_partially \
    persisted_leaf_order_changes_only_on_publication

register_cases "$windows_storage_owner" \
    windows_path_storage_fails_before_path_io

# C03 private inbound TLS plus the four remaining product certificate cases.
register_cases "$tls_owner" \
    strict_mitm_preserves_single_and_dual_protocol_alpn_sets \
    strict_mitm_async_activation_reuses_exact_cache_entry \
    strict_mitm_activation_wait_is_cancellation_safe \
    post_spawn_cancellation_remains_joined_by_manager_shutdown \
    mitm_transport_is_consuming_and_has_no_raw_extraction \
    tls_versions_accept_12_and_13_and_reject_older \
    alpn_exact_h1_h2_dual_no_alpn_and_unknown \
    canonical_sni_dns_ip_and_mismatch_matrix \
    tls_handshake_timeout_cancellation_and_shutdown_join \
    static_and_dynamic_identity_reject_mismatched_key

if [[ ${1:-} == --requirements ]]; then
    for index in "${!required_cases[@]}"; do
        printf '%s\t%s\n' "${required_owners[$index]}" "${required_cases[$index]}"
    done
    exit 0
fi
if (($# != 0)); then
    printf 'usage: %s [--requirements]\n' "$0" >&2
    exit 2
fi

declare -a owners=(
    "$contracts_owner"
    "$manager_owner"
    "$standalone_owner"
    "$storage_owner"
    "$generated_storage_owner"
    "$leaf_storage_owner"
    "$windows_storage_owner"
    "$managed_process_owner"
    "$tls_owner"
)

inventory_name() {
    printf '%s' "$1" | tr '/.' '__'
}

for owner in "${owners[@]}"; do
    name=$(inventory_name "$owner")
    cargo run --quiet --locked \
        --manifest-path "$CHECKER_MANIFEST" \
        -p pipeline-ownership-check -- inventory "$ROOT" "$owner" \
        >"$INVENTORY_ROOT/$name"
done

failures=0
for index in "${!required_cases[@]}"; do
    expected_owner=${required_owners[$index]}
    case_id=${required_cases[$index]}
    expected_inventory="$INVENTORY_ROOT/$(inventory_name "$expected_owner")"
    if grep -Fxq -- "$case_id" "$expected_inventory"; then
        continue
    fi

    found_owner=
    for owner in "${owners[@]}"; do
        [[ $owner == "$expected_owner" ]] && continue
        if grep -Fxq -- "$case_id" "$INVENTORY_ROOT/$(inventory_name "$owner")"; then
            found_owner=$owner
            break
        fi
    done

    if [[ -n $found_owner ]]; then
        printf 'wrong owner for P11 MITM test case: %s (expected %s, found %s)\n' \
            "$case_id" "$expected_owner" "$found_owner" >&2
    else
        printf 'missing P11 MITM test case in %s: %s\n' \
            "$expected_owner" "$case_id" >&2
    fi
    failures=$((failures + 1))
done

if ((failures != 0)); then
    printf 'P11 MITM test inventory failed with %d ownership error(s)\n' \
        "$failures" >&2
    exit 1
fi

printf 'P11 C01-C03 MITM test inventory passed (%d exact owner/case pairs)\n' \
    "${#required_cases[@]}"
