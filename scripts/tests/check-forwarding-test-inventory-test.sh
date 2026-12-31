#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/forwarding-inventory-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/baseline"
mkdir -p "$BASELINE/scripts"
cp "$SOURCE_ROOT/scripts/check-forwarding-test-inventory.sh" "$BASELINE/scripts/"

pipeline_cases=(
    response_dispatches_once_without_forwarding
    valid_forward_pair_is_built_from_its_actual_input_and_dispatched_once
    semantically_identical_foreign_complete_pair_fails_closed
    stale_plan_and_newer_same_lineage_request_fail_closed
    dropping_pending_decision_drops_request_context_and_sidecar
    dropping_pending_response_drops_response_context_and_sidecar
    dropping_pending_forward_drops_exchange_context_and_sidecar
    execution_consumes_one_non_clone_context_by_signature
    dropping_pending_fail_closed_drops_error_context_and_sidecar
)
credential_cases=(
    absent_destination_projection_enforces_exact_shared_limits
    cancellation_before_atomic_publication_leaves_headers_unchanged
    cancellation_precedes_final_projection_validation
    duplicate_credential_destinations_are_rejected_before_projection
    exact_capacity_projection_failure_leaves_headers_unchanged
    final_projection_replaces_all_existing_destination_values
    header_value_conversion_preserves_zeroizing_owner_allocation
    replacement_projection_enforces_exact_shared_limits
    staged_publication_preserves_duplicate_order_and_sensitive_bits
)
executor_cases=(
    connect_stage_reports_its_exact_timeout
    connect_timeout_starts_immediately_before_connect
    credential_failure_occurs_after_handshake_without_sending_request
    direct_forwarding_delivers_body_trailers_and_retains_lifetime
    early_upgrade_shutdown_releases_request_and_response_resources
    foreign_target_binding_is_rejected_before_dial
    http1_credential_field_overflow_sends_no_request
    http1_credential_publication_accepts_exact_field_capacity
    http2_credential_byte_overflow_opens_no_stream
    http2_credentials_publish_after_handshake_and_send_once
    http_parent_receives_canonical_absolute_form
    https_parent_connect_keeps_origin_credentials_inside_nested_tls
    https_parent_negotiates_tls_before_absolute_form_forwarding
    malformed_switching_response_aborts_the_owned_driver
    origin_protocol_translation_matrix
    parent_connect_carries_no_origin_credentials
    parent_hop_uses_the_selected_origin_protocol
    rejected_upgrade_returns_an_owned_ordinary_response
    response_head_timeout_aborts_and_joins_the_driver
    response_mutations_are_followed_by_shared_sanitation
    switching_protocols_is_revalidated_after_response_mutations
    unsolicited_switching_response_is_rejected
    upgrade_credential_field_overflow_sends_no_request
    upgrade_credential_publication_accepts_exact_field_capacity
    upgrade_handshake_returns_one_privately_owned_transport_and_driver
    upgrade_rejects_101_before_request_flush_completion
    upgrade_waits_for_complete_fixed_and_streamed_request_bodies
)
parent_auth_cases=(
    basic_credentials_validate_text_and_bounds_without_echoing_secrets
    basic_activation_enforces_parent_route_and_verified_tls_unless_opted_out
    basic_connect_challenge_http_and_https_keep_origin_credentials_inside_tunnel
    basic_connect_preemptive_authenticates_first_request_only_on_parent_hop
    basic_connect_challenges_have_bounded_classified_failures
    basic_plain_http_is_preemptive_with_origin_authorization_on_both_parent_transports
    basic_plain_http2_parent_publishes_both_credentials_on_both_transports
    basic_plain_http_rejection_does_not_replay_streamed_body
    basic_origin_407_inside_tunnel_is_not_parent_authentication_failure
    basic_connect_retry_respects_cancellation_and_existing_deadline
)
executor_security_cases=(
    cancelled_response_driver_join_maps_to_cancelled
    early_response_retains_late_request_body_limit_classification
    http1_content_length_emits_request_complete_once_at_exact_exhaustion
    http1_synthesized_chunked_framing_enforces_exact_projection
    http2_content_length_translates_to_canonical_http1_chunked
    http2_undeclared_trailers_fail_under_deny_policy
    http2_valid_empty_request_emits_request_complete_once
    http1_allowed_trailers_fail_when_transport_cannot_preserve_them
    http1_chunked_request_completes_without_transport_trailer_polling
    http1_hidden_trailers_fail_before_request_eof
    ordinary_request_body_preserves_limit_and_deadline_classification
    protected_upgrade_rejects_late_credential_extension_insertion_and_releases
    rejected_upgrade_actor_owns_the_downstream_abort_capability
    upgrade_request_body_preserves_limit_and_deadline_classification
)
upgrade_security_cases=(
    failed_upstream_upgrade_aborts_and_releases_every_owner_before_commit
    finite_shutdown_cancels_pending_http_upgrade_without_abandonment
    h2_and_intent_policy_mismatch_fail_before_admission
    precommit_upstream_upgrade_wait_obeys_absolute_deadline
    request_wait_drop_cancels_and_releases_precommit_handshake
    shutdown_winning_before_commit_cleans_the_returned_entry_plan_exactly_once
)
network_cases=(
    actual_peer_must_equal_the_pinned_candidate
    connected_target_retains_exact_resolution_and_semantic_identity
    empty_and_oversized_resolution_fail_closed
    enumeration_failure_denies_resolution_and_both_dial_boundaries
    failed_candidates_are_exhausted_in_pinned_order
    literal_targets_are_rejected_synchronously_without_dns
    live_address_changes_are_checked_before_and_after_dial
    mapped_ipv6_and_scoped_link_local_identity_are_canonical
    mixed_protected_answer_set_fails_closed
    parent_literal_control_origin_denies_before_parent_dns
    parent_resolves_only_parent_hop_and_rejects_local_parent
    preflight_binding_rejects_target_protocol_route_and_guard_substitution
    prepared_and_resolved_tokens_reject_a_foreign_guard
    reserved_control_route_protects_the_exact_canonical_subtree
    resolution_is_exactly_once_deduplicated_and_pinned
    sealed_dev_harness_grants_only_the_exact_mapped_local_parent
    sealed_dev_harness_has_no_system_dns_fallback
    sealed_dev_harness_mapping_count_is_bounded
    static_facts_reject_zero_overlap_and_inconsistent_control_inputs
    unscoped_link_local_peer_closes_before_bytes
    wildcard_listener_rejects_unenumerated_loopback_dns_answer
    wildcard_listener_rejects_unenumerated_loopback_literal
)
request_cases=(
    denied_trailer_event_is_not_treated_as_request_completion
    trailer_conversion_preserves_interleaved_duplicate_order
    zero_byte_content_length_completes_without_a_trailer_phase
)
response_cases=(
    absolute_deadline_has_priority_over_ready_transport_data
    bounds_raw_trailers_before_sanitizing_hop_fields
    buffered_slice_precedes_idle_timeout_without_reset
    cancellation_aborts_driver_and_releases_lifetime
    consecutive_empty_response_frames_are_work_bounded_and_fail_closed
    driver_join_cancellation_wins_over_ready_deadline
    drop_aborts_driver_and_releases_lifetime
    http1_driver_error_is_sticky_without_trailer_polling
    idle_deadline_fails_pending_body_and_records_failure
    interleaved_empty_response_frames_have_no_lifetime_total_cap
    rejects_wire_bytes_above_the_checked_limit
    returns_sanitized_neutral_trailers_and_preserves_duplicates
    slices_transport_frames_without_recounting_wire_bytes
    terminal_driver_drain_is_bounded_after_trailers
    transport_body_error_aborts_and_joins_the_driver
    transport_body_error_remains_sticky_after_driver_join
)
response_security_cases=(
    abort_capable_trailers_wait_for_final_chunk_and_complete_sanitized
    blocked_trailer_publication_expires_delivery_watchdog
    clean_actor_waits_for_the_last_delivered_chunk
    closed_trailer_receiver_records_cancelled_before_release
    complete_chunk_without_consumption_expires_delivery_watchdog
    deadline_before_end_publication_never_records_completed
    declared_over_limit_aborts_before_body_publication
    declared_over_limit_pending_terminal_expires_and_releases_exactly_once
    delivery_guards_are_fifo_with_exact_rollback_and_no_late_progress
    downstream_drop_before_end_publication_records_cancelled
    dropping_downstream_receiver_cancels_and_joins_without_abort_callback
    empty_response_without_end_observation_expires_delivery_watchdog
    final_chunk_clone_controls_delivery_completion
    final_delivery_and_end_ack_win_at_the_idle_boundary
    full_downstream_channel_is_bounded_by_idle_watchdog
    idle_watchdog_fires_without_downstream_body_polling
    no_abort_response_completes_at_queue_publication
    pending_completed_terminal_is_bounded_by_absolute_deadline
    pending_failed_terminal_expires_with_original_error_and_exact_cleanup
    shared_cancellation_before_end_publication_never_records_completed
    trailer_conversion_failure_aborts_before_release_and_records_failed
    wire_limit_aborts_downstream_before_releasing_resources
)
tls_cases=(
    activator_uses_exact_snapshot_custom_and_combined_roots
    configuration_validation_eagerly_checks_origin_and_parent_tls
    configuration_validation_rejects_foreign_custom_roots
    configuration_validation_requires_snapshot_system_roots
    fixed_parent_ip_authenticated_names_disable_sni
    negotiated_alpn_validation_is_exact
    profiles_use_exact_protocol_alpn_and_dns_sni
)
plan_cases=(
    outbound_protocol_sets_preserve_order_and_select_exactly
    plan_rejects_security_name_upgrade_and_parent_endpoint_mismatch
)
c04_managed_policy_cases=(
    invalid_and_protected_endpoints_override_every_grant
    mapped_literal_and_whole_answer_set_policy_are_identical
    policy_allows_global_default_and_exact_non_global_grants
)
c04_managed_network_cases=(
    managed_literal_uses_identical_policy_without_dns
    managed_live_policy_changes_deny_before_and_after_dial
    managed_mixed_answer_set_fails_before_pinning
    managed_peer_mismatch_closes_the_single_connected_stream
    managed_resolution_deduplicates_once_and_has_no_dial_fallback
    managed_success_returns_the_actual_selected_peer
)
c04_managed_session_cases=(
    drop_aborts_live_session_and_task_once
    initial_claim_obeys_exact_deadline_and_aborts_once
    renewal_never_extends_the_claim_cap
    renewal_inside_termination_grace_remains_paced_and_stop_wins
    revoke_timeout_and_invalid_renewal_abort_the_exact_session
    terminal_completion_closes_and_joins_the_exact_session
    terminal_stop_wins_when_socket_abort_releases_ready_renewal
)
c04_managed_tls_cases=(
    managed_alpn_evidence_requires_an_explicit_exact_selection
)
c04_managed_embedding_cases=(
    allow_uses_real_managed_session_and_releases_for_rebind
    deny_never_accepts_origin_and_rebinds
    managed_authority_latency_does_not_age_http_handshake_timeout
    managed_absolute_deadline_commits_failed_without_origin_write
    managed_cancellation_commits_cancelled_without_origin_write
    managed_lease_revocation_closes_origin_before_failed_terminal
    managed_redemption_failure_closes_origin_before_failed_terminal
    managed_started_audit_failure_precedes_resolution_and_redemption
    managed_durable_audit_ledger_reconciles_ambiguous_rows
    managed_reused_handle_is_rejected_after_tls_before_origin_write
    managed_absolute_lease_expiry_closes_origin_once
)

write_test_module() {
    local source_file=$1
    shift
    mkdir -p "$(dirname -- "$source_file")"
    {
        printf '%s\n' '#[cfg(test)]' 'mod tests {'
        local case_id
        for case_id in "$@"; do
            printf '    #[test]\n    fn %s() {}\n' "$case_id"
        done
        printf '%s\n' '}'
    } >"$source_file"
}

write_test_module "$BASELINE/crates/http-access-runtime/src/pipeline.rs" \
    "${pipeline_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/forwarding_credentials.rs" \
    "${credential_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/forwarding_executor.rs" \
    "${executor_cases[@]}" "${executor_security_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/parent_proxy_auth_tests.rs" \
    "${parent_auth_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/http_upgrade.rs" \
    "${upgrade_security_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/forwarding_network.rs" \
    "${network_cases[@]}" "${c04_managed_network_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/forwarding_request.rs" \
    "${request_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/forwarding_response.rs" \
    "${response_cases[@]}" "${response_security_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/forwarding_tls.rs" \
    "${tls_cases[@]}" "${c04_managed_tls_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/managed_network.rs" \
    "${c04_managed_policy_cases[@]}"
write_test_module "$BASELINE/crates/http-access-runtime/src/managed_session.rs" \
    "${c04_managed_session_cases[@]}"
write_test_module "$BASELINE/fixtures/consumer-harness/managed/tests/managed_embedding.rs" \
    "${c04_managed_embedding_cases[@]}"
write_test_module "$BASELINE/crates/http-access-types/src/plan.rs" \
    "${plan_cases[@]}"

runner() {
    PIPELINE_OWNERSHIP_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
        "$1/scripts/check-forwarding-test-inventory.sh"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'shared forwarding test inventory passed (9 pipeline cases, 78 unique C03 targets for 98 source cases, 6 additional network regressions, 2 request security regressions, 20 executor/upgrade security regressions, 22 response security regressions, 28 C04 managed cases)' \
    "$TEST_ROOT/pass.log"

expect_failure() {
    local root=$1
    local description=$2
    if runner "$root" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    grep -Fq 'missing shared forwarding test case' "$TEST_ROOT/failure.log"
}

missing_pipeline="$TEST_ROOT/missing-pipeline"
cp -R "$BASELINE" "$missing_pipeline"
sed -i '/fn response_dispatches_once_without_forwarding()/d' \
    "$missing_pipeline/crates/http-access-runtime/src/pipeline.rs"
expect_failure "$missing_pipeline" 'missing pipeline case'

renamed_pipeline="$TEST_ROOT/renamed-pipeline"
cp -R "$BASELINE" "$renamed_pipeline"
sed -i 's/dropping_pending_fail_closed_drops_error_context_and_sidecar/renamed_fail_closed_case/' \
    "$renamed_pipeline/crates/http-access-runtime/src/pipeline.rs"
expect_failure "$renamed_pipeline" 'renamed pipeline regression'

empty_pipeline="$TEST_ROOT/empty-pipeline"
cp -R "$BASELINE" "$empty_pipeline"
printf '%s\n' '#[cfg(test)]' 'mod tests {}' \
    >"$empty_pipeline/crates/http-access-runtime/src/pipeline.rs"
expect_failure "$empty_pipeline" 'empty pipeline inventory'

missing_network="$TEST_ROOT/missing-network"
cp -R "$BASELINE" "$missing_network"
sed -i '/fn actual_peer_must_equal_the_pinned_candidate()/d' \
    "$missing_network/crates/http-access-runtime/src/forwarding_network.rs"
expect_failure "$missing_network" 'missing C03 network case'

missing_c03_response="$TEST_ROOT/missing-c03-response"
cp -R "$BASELINE" "$missing_c03_response"
sed -i '/fn transport_body_error_aborts_and_joins_the_driver()/d' \
    "$missing_c03_response/crates/http-access-runtime/src/forwarding_response.rs"
expect_failure "$missing_c03_response" 'missing new C03 response case'

missing_consecutive_empty_response="$TEST_ROOT/missing-consecutive-empty-response"
cp -R "$BASELINE" "$missing_consecutive_empty_response"
sed -i '/fn consecutive_empty_response_frames_are_work_bounded_and_fail_closed()/d' \
    "$missing_consecutive_empty_response/crates/http-access-runtime/src/forwarding_response.rs"
expect_failure "$missing_consecutive_empty_response" \
    'missing consecutive empty response bound regression'

missing_interleaved_empty_response="$TEST_ROOT/missing-interleaved-empty-response"
cp -R "$BASELINE" "$missing_interleaved_empty_response"
sed -i '/fn interleaved_empty_response_frames_have_no_lifetime_total_cap()/d' \
    "$missing_interleaved_empty_response/crates/http-access-runtime/src/forwarding_response.rs"
expect_failure "$missing_interleaved_empty_response" \
    'missing interleaved empty response progress regression'

renamed_c03_credential="$TEST_ROOT/renamed-c03-credential"
cp -R "$BASELINE" "$renamed_c03_credential"
sed -i 's/header_value_conversion_preserves_zeroizing_owner_allocation/renamed_owner_conversion_case/' \
    "$renamed_c03_credential/crates/http-access-runtime/src/forwarding_credentials.rs"
expect_failure "$renamed_c03_credential" 'renamed new C03 credential case'

missing_c03_plan="$TEST_ROOT/missing-c03-plan"
cp -R "$BASELINE" "$missing_c03_plan"
sed -i '/fn outbound_protocol_sets_preserve_order_and_select_exactly()/d' \
    "$missing_c03_plan/crates/http-access-types/src/plan.rs"
expect_failure "$missing_c03_plan" 'missing C03 plan case'

missing_c03_upgrade="$TEST_ROOT/missing-c03-upgrade"
cp -R "$BASELINE" "$missing_c03_upgrade"
sed -i '/fn upgrade_rejects_101_before_request_flush_completion()/d' \
    "$missing_c03_upgrade/crates/http-access-runtime/src/forwarding_executor.rs"
expect_failure "$missing_c03_upgrade" 'missing new C03 upgrade case'

missing_batch_a_credential="$TEST_ROOT/missing-batch-a-credential"
cp -R "$BASELINE" "$missing_batch_a_credential"
sed -i '/fn http2_credentials_publish_after_handshake_and_send_once()/d' \
    "$missing_batch_a_credential/crates/http-access-runtime/src/forwarding_executor.rs"
expect_failure "$missing_batch_a_credential" 'missing Batch A credential case'

missing_batch_b_parent="$TEST_ROOT/missing-batch-b-parent"
cp -R "$BASELINE" "$missing_batch_b_parent"
sed -i '/fn https_parent_connect_keeps_origin_credentials_inside_nested_tls()/d' \
    "$missing_batch_b_parent/crates/http-access-runtime/src/forwarding_executor.rs"
expect_failure "$missing_batch_b_parent" 'missing Batch B parent case'

missing_executor_security="$TEST_ROOT/missing-executor-security"
cp -R "$BASELINE" "$missing_executor_security"
sed -i '/fn http2_undeclared_trailers_fail_under_deny_policy()/d' \
    "$missing_executor_security/crates/http-access-runtime/src/forwarding_executor.rs"
expect_failure "$missing_executor_security" 'missing executor security regression'

mutations=13
for case_id in "${parent_auth_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-parent-auth-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/parent_proxy_auth_tests.rs"
    expect_failure "$missing" "missing parent authentication regression $case_id"
done

for case_id in \
    http1_allowed_trailers_fail_when_transport_cannot_preserve_them \
    http1_chunked_request_completes_without_transport_trailer_polling \
    http1_hidden_trailers_fail_before_request_eof \
    rejected_upgrade_actor_owns_the_downstream_abort_capability
do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-new-executor-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/forwarding_executor.rs"
    expect_failure "$missing" "missing new executor security regression $case_id"
done

for case_id in "${upgrade_security_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-upgrade-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/http_upgrade.rs"
    expect_failure "$missing" "missing upgrade security regression $case_id"
done

for case_id in "${response_security_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-response-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/forwarding_response.rs"
    expect_failure "$missing" "missing response security regression $case_id"
done

for case_id in "${c04_managed_policy_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-managed-policy-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/managed_network.rs"
    expect_failure "$missing" "missing C04 managed policy regression $case_id"
done

for case_id in "${c04_managed_network_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-managed-network-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/forwarding_network.rs"
    expect_failure "$missing" "missing C04 managed network regression $case_id"
done

for case_id in "${c04_managed_session_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-managed-session-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/managed_session.rs"
    expect_failure "$missing" "missing C04 managed session regression $case_id"
done

for case_id in "${c04_managed_tls_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-managed-tls-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/crates/http-access-runtime/src/forwarding_tls.rs"
    expect_failure "$missing" "missing C04 managed TLS regression $case_id"
done

for case_id in "${c04_managed_embedding_cases[@]}"; do
    mutations=$((mutations + 1))
    missing="$TEST_ROOT/missing-managed-smoke-$mutations"
    cp -R "$BASELINE" "$missing"
    sed -i "/#\[test\]/{N; /fn $case_id()/d;}" \
        "$missing/fixtures/consumer-harness/managed/tests/managed_embedding.rs"
    expect_failure "$missing" "missing C04 managed embedding regression $case_id"
done

printf 'shared forwarding test inventory mutation tests passed (%d mutations)\n' "$mutations"
