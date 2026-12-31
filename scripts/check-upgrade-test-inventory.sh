#!/usr/bin/env bash
set -euo pipefail

ROOT=${UPGRADE_TEST_INVENTORY_ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}
CHECKER_MANIFEST=${UPGRADE_TEST_INVENTORY_CHECK_MANIFEST:-"$ROOT/Cargo.toml"}
RUNTIME_OWNER=crates/http-access-runtime/src/upgrade_runtime.rs
RELAY_OWNER=crates/http-access-runtime/src/upgrade_relay.rs
CAPACITY_OWNER=crates/http-access-runtime/src/upgrade_relay/capacity.rs
TMP=$(mktemp -d "${TMPDIR:-/tmp}/upgrade-test-inventory.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT INT TERM

runtime_cases=(
    constructor_binds_baseline_relay_capacity
    upgrade_admission_and_relay_bounds
    handshake_cannot_poll_before_atomic_registration
    identifier_exhaustion_is_mutation_free
    handshake_task_releases_admission_on_pre101_failure
    shutdown_cancels_and_joins_parked_uncommitted_handshake
    shutdown_waiter_cancellation_retry_joins_same_supervisor
    runtime_drop_aborts_every_owned_task
    runtime_drop_drains_supervised_raw_teardown
    runtime_drop_wins_against_inflight_commit_before_coordinator_registration
    inflight_commit_registration_precedes_runtime_drop_stop_and_drains
    coordinator_panic_leaves_raw_teardown_joinable_by_supervisor
    coordinator_abort_leaves_raw_teardown_joinable_by_supervisor
    setup_waits_for_supervisor_raw_registration_acknowledgment
    stopped_supervisor_preserves_shutdown_stamp_or_uses_setup_failure_fallback
    upgrade_commit_shutdown_race_linearizes_registration
    upgrade_admission_shutdown_race_linearizes_registry_snapshot
    upgraded_stream_wire_rotation_is_lifetime_bounded
    coordinator_registration_failure_does_not_poll_setup
    committed_origin_park_is_aborted_after_coordinator_close
    committed_origin_panic_is_reported_and_terminalized
    repeated_quick_close_restores_one_slot_exactly
    graceful_relay_half_close_waits_for_the_peer_direction
    graceful_relay_half_close_extends_drain_while_reverse_traffic_is_active
    graceful_half_close_gets_a_fresh_terminal_cleanup_deadline
    graceful_relay_drain_timeout_bounds_an_unresponsive_peer
    exact_relay_cause_reaches_terminal_control
    lifetime_and_shutdown_closing_stop_relays_before_close_grace
    terminal_cleanup_uses_grace_then_cutoff_aborts_and_joins
    lifetime_natural_close_and_shutdown_choose_one_cause
    finite_equal_stop_and_cutoff_aborts_without_downstream_cleanup_grace
    finite_shutdown_aborts_stubborn_uncommitted_handshake_at_deadline
    setup_failure_and_panic_are_pre_relay_terminal_paths
    raw_teardown_is_joined_before_entry_closes
    raw_teardown_panic_is_reported_by_the_committed_owner
    raw_teardown_that_ignores_stop_is_aborted_at_shared_cleanup_cutoff
    registered_handshake_panic_before_resource_extraction_releases_accounting
    lowered_cleanup_cutoff_interrupts_established_cleanup
    shutdown_between_setup_check_and_authorization_prevents_setup_poll
    lowered_cutoff_before_close_authorization_prevents_close_poll
    terminal_or_deadline_pending_setup_completion_drops_relays_unpolled
    terminal_transition_before_next_setup_poll_prevents_setup_success
    setup_poll_can_reentrantly_submit_terminal_without_deadlock
    synchronous_setup_builder_is_guarded_by_terminal_transition
    terminal_before_guarded_setup_poll_skips_builder
    setup_poll_can_reentrantly_begin_shutdown_without_deadlock
    setup_poll_panic_clears_polling_and_finishes_reentrant_terminal
    waiting_terminal_submission_cannot_reopen_closed_entry
    coordinator_preserves_cleanup_grace_when_deadlines_lowered_before_first_poll
    upgrade_terminal_races_release_resources_once
    finite_shutdown_only_lowers_committed_deadlines
    managed_lease_failure_before_101_publishes_nothing_and_closes_once
    successful_commit_transfers_request_admission_and_keeps_terminal_resources
    physical_relay_join_precedes_established_close_and_terminal_finish
    post_commit_uses_one_upgrade_lifetime_clock
    half_close_activity_cannot_advance_past_the_refreshed_idle_stop
    half_close_activity_cannot_advance_past_the_application_stop
    half_close_activity_cannot_advance_past_the_cleanup_limit
    shutdown_lowering_survives_activity_and_terminal_close
    committed_upgrade_retains_response_observation_through_terminal_completion
)

relay_cases=(
    capacity_control_fallback_reports_count_and_native_buffer_skips
    server_capacity_errors_write_retry_close_directly
    publication_capacity_respects_closed_failure_action
    capacity_peer_close_cancels_opposite_held_hook
    capacity_continue_compressed_directions_progress_independently
    capacity_continue_does_not_override_deny_or_receiver_local_capacity
    capacity_continue_growth_and_accepted_replacement_release_storage_both_directions
    capacity_continue_initial_count_and_bytes_preserve_fragmented_messages_both_directions
    capacity_continue_native_hook_capacity_preserves_current_revision
    client_deny_closes_unfinished_server_capacity_bypass_without_continuation
    held_successor_fragment_cap_releases_all_storage_on_cancellation
    held_successor_fragment_metadata_is_bounded_and_replays_zero_and_small_frames
    peer_close_during_unfinished_capacity_bypass_reports_truncated_source
    replacement_candidate_uses_shared_message_owner_without_a_second_wire_charge
    passive_takeover_negotiation_exposes_directional_facts_but_active_rejects_it
    passive_fragmented_observation_excludes_interleaved_control_payloads
    passive_semantic_observation_gaps_takeover_instead_of_using_stateless_decoder
    takeover_capture_preserves_encoded_fragments_and_reports_lost_message_sequences
    upgrade_scratch_projection_is_independent_of_message_limit
    upgrade_context_accepts_class_specific_scratch_below_profile_maximum
    opaque_relay_is_bidirectional_and_closes_without_detached_work
    opaque_relay_flushes_each_interactive_write
    protected_server_control_frames_flush_before_continue_or_return
    upgrade_idle_is_shared_across_both_relay_directions
    upgrade_absolute_deadline_is_not_reset_by_activity
    dropping_unpolled_relay_futures_closes_both_owned_streams
    opaque_preparation_allocates_two_exact_buffers_and_is_atomic_on_failure
    protected_websocket_redacts_only_client_to_upstream_messages
    protected_websocket_redacts_client_control_frame_application_data
    message_processing_constrains_compression_offer_before_upstream_handshake
    processed_websocket_client_binding_redacts_and_does_not_observe_server
    processed_compressed_client_without_redaction_forwards_decoded_message
    processed_server_disarms_closed_command_channels_and_finishes_peer_half_close
    processed_server_header_completion_is_not_cancelled_by_pending_command
    invalid_synthesis_attempts_upstream_1008_while_downstream_close_is_blocked
    processed_websocket_deny_completes_downstream_1008_when_upstream_close_fails
    processed_websocket_deny_preserves_upstream_1008_when_downstream_close_fails
    processed_websocket_deny_suppresses_original_and_closes_with_policy_violation
    processed_websocket_invalid_synthesis_is_atomic_and_honors_failure_disposition
    processed_websocket_processor_failure_uses_bound_disposition
    processed_websocket_synthesis_close_writes_messages_before_normal_close
    processed_websocket_synthesis_is_ordered_and_keep_open_allows_next_message
    prepublication_failures_preserve_original_and_successor_order
    synthetic_fail_open_resource_denial_does_not_taint_later_message_error
    websocket_frame_and_fragmented_message_limits_fail_closed
    protected_request_extension_policy_is_applied_before_negotiation
    websocket_extension_response_mutations_cannot_hide_negotiation
    websocket_handshake_rejects_invalid_extensions_and_disallowed_compression
    processing_rejects_invalid_negotiation_before_relay_preparation
    websocket_close_is_forwarded_and_finishes_the_direction
    processed_server_rejects_client_only_close_code_1010
    websocket_capture_rotates_epochs_only_at_logical_message_boundaries
    unprotected_websocket_relays_raw_messages_and_captures_both_directions
    unprotected_websocket_close_finishes_after_forwarding_the_full_frame
    unprotected_websocket_observes_capture_enabled_after_the_upgrade
    capture_only_scanner_omits_unsupported_malformed_and_oversized_messages
    capture_saturation_omits_message_without_delaying_websocket_relay
    capture_body_refusal_omits_once_and_suppresses_later_callbacks
    incomplete_fragmented_capture_submits_metadata_and_releases_budget
    protected_protocol_error_submits_incomplete_capture_once
    protected_server_capture_reports_complete_incomplete_and_omitted_bodies
    checked_handshake_facts_are_independent_of_observation
    capture_attempt_receives_encoded_unmasked_fragments_only_after_admission
    capture_refusal_allocates_no_relay_memory_and_never_delays_forwarding
    mandatory_relay_allocations_consume_exact_admission_authority
    fixed_upgrade_projection_does_not_reserve_the_semantic_message_limit
    protected_message_admission_denial_closes_with_1013_and_observes_fact
    protected_message_storage_charges_only_live_allocation_capacity
    protected_message_capacity_has_no_metadata_headroom_requirement
    many_fragment_growth_has_logarithmic_reallocation_and_linear_copy_bound
    processed_fragmented_client_message_with_interleaved_ping_reaches_hook_once
    processed_fragmented_compressed_server_message_replaces_once_and_keeps_ping_live
    server_denial_after_upgrade_coordinates_policy_close_without_http_synthesis
    server_denial_after_client_half_close_still_writes_downstream_1008
    coordinated_server_denial_writes_direct_when_peer_writer_is_gone
    simultaneous_direction_denials_coordinate_without_writer_deadlock
    invalid_server_text_replacement_fails_open_before_message_publication
    server_only_processing_keeps_client_native_redaction
    server_only_processing_preserves_unbound_client_wire_frames_beyond_active_limits
    processed_client_replacement_is_emitted_as_one_uncompressed_fin_frame
    effective_replacement_observation_precedes_first_byte_publication
    retained_message_active_fence_reports_publication_started
    effective_message_fence_reports_not_published_on_first_write_failure
    effective_fences_commit_after_header_byte_when_payload_write_fails
    effective_fences_commit_after_header_byte_when_flush_fails
    passive_client_observation_preserves_exact_wire_without_a_decision_wait
    passive_client_and_server_observers_coexist_on_one_session
    dual_passive_views_preserve_original_and_published_replacement_in_both_directions
    dual_passive_view_admission_and_callback_loss_are_independent
    passive_view_slots_reject_wrong_view_and_direction
    passive_server_capacity_loss_preserves_exact_wire_and_reports_gap
    passive_server_effective_observation_composes_with_active_replacement
    passive_server_effective_observation_composes_with_client_processing_and_redaction
    passive_server_observation_stays_byte_exact_with_client_active_processing
    passive_server_oversize_preserves_exact_wire_and_truncates_observation
    dropped_effective_message_still_reserves_its_completion_terminal
    unfinished_fragment_then_eof_gaps_and_truncates_passive_source
    invalid_control_inside_fragment_gaps_observation_but_preserves_wire
    stray_final_continuation_gaps_without_consuming_a_message_sequence
    invalid_replacement_aborts_active_fence_but_fences_fail_open_effective_view
    processed_binary_client_replacement_keeps_binary_class
    unchanged_native_pass_presents_revision_zero_and_changed_pass_rejects_a_stale_basis
    processed_text_client_message_utf8_is_validated_before_the_hook
    processed_invalid_replacement_applies_failure_action
    client_ping_and_pong_relay_during_a_held_decision
    client_close_during_a_held_decision_cancels_the_hook_and_closes
    client_close_cancels_a_held_server_hook
    upstream_close_cancels_held_client_without_applying_deny_failure_action
    server_synthesize_decision_uses_server_continue_failure_action
    server_decision_budget_expiry_uses_server_deny_failure_action
    processed_client_messages_are_published_in_sequence_behind_a_held_decision
    client_control_frames_stay_live_behind_a_buffered_successor_during_a_hold
    fragmented_successor_with_interleaved_ping_is_buffered_and_published_in_order
    read_ahead_stops_after_one_complete_successor_message
    held_client_decisions_do_not_block_other_connections_or_server_messages
    synthetic_server_messages_are_observed_only_with_include_synthetic
    failure_post_publication_drop_message_keeps_the_stream_open
    failure_post_publication_static_synthesis_and_close_map_failures
    decision_budget_expiry_cancels_the_hook_and_applies_failure_action
    decision_ready_after_deadline_during_partial_header_cannot_be_applied
    blocked_control_write_cannot_extend_a_client_decision_past_its_deadline
    dropping_a_held_client_relay_publishes_sticky_hook_cancellation
    dropping_server_relay_mid_publication_reports_one_failed_delivery
    dropped_server_source_completion_preserves_recorded_failure_class
    malformed_server_frame_completes_source_once_as_transport_failure
    oversized_server_message_completes_source_as_truncated
    partial_server_message_eof_is_a_transport_failure
    server_publication_failure_policy_cancels_the_source
    control_frame_application_data_follows_profile_representation
    message_binding_rejects_invalid_configuration
    message_processing_keeps_direction_bindings_independent
)

capacity_cases=(
    both_directions_keep_independent_fixed_codecs_and_release_on_cancellation
    bounded_writer_preserves_masking_across_chunk_boundaries
    capacity_relay_bounds_inflated_text_without_screening_allocations
    capacity_relay_validates_fragmented_text_and_relays_interleaved_ping
    completed_parked_continuations_are_not_read_again_and_next_message_remains_queued
    decoded_limit_is_cumulative_without_storing_payload
    partial_parked_payload_resumes_mask_at_original_offset
    retained_payload_is_checked_before_publication_and_reframed
    stalled_fragment_boundary_services_peer_close_and_acknowledges_it
    stalled_fragment_boundary_services_resource_close_after_peer_half_close
    synthetic_batch_is_deferred_but_does_not_hide_close_behind_it
    utf8_accepts_split_codepoints_and_rejects_invalid_or_truncated_text
)

if [[ ${1:-} == --requirements ]]; then
    printf '%s\n' "${runtime_cases[@]}" | sed "s|^|$RUNTIME_OWNER\t|"
    printf '%s\n' "${relay_cases[@]}" | sed "s|^|$RELAY_OWNER\t|"
    printf '%s\n' "${capacity_cases[@]}" | sed "s|^|$CAPACITY_OWNER\t|"
    exit 0
fi
if (($# != 0)); then
    printf 'usage: %s [--requirements]\n' "$0" >&2
    exit 2
fi

collect() {
    local owner=$1
    local output=$2
    cargo run --quiet --locked --manifest-path "$CHECKER_MANIFEST" \
        -p pipeline-ownership-check -- inventory "$ROOT" "$owner" >"$output"
}

printf '%s\n' "${runtime_cases[@]}" | sort >"$TMP/runtime.expected"
printf '%s\n' "${relay_cases[@]}" | sort >"$TMP/relay.expected"
printf '%s\n' "${capacity_cases[@]}" | sort >"$TMP/capacity.expected"
collect "$CAPACITY_OWNER" "$TMP/capacity.actual"
collect "$RUNTIME_OWNER" "$TMP/runtime.actual"
collect "$RELAY_OWNER" "$TMP/relay.actual"

failures=0
compare_inventory() {
    local label=$1
    local owner=$2
    local expected=$3
    local actual=$4
    local missing extra
    missing=$(comm -23 "$expected" "$actual")
    extra=$(comm -13 "$expected" "$actual")
    if [[ -n $missing ]]; then
        while IFS= read -r case_id; do
            printf 'missing P11 C04 %s test case in %s: %s\n' \
                "$label" "$owner" "$case_id" >&2
            failures=$((failures + 1))
        done <<<"$missing"
    fi
    if [[ -n $extra ]]; then
        while IFS= read -r case_id; do
            printf 'unexpected P11 C04 %s test case in %s: %s\n' \
                "$label" "$owner" "$case_id" >&2
            failures=$((failures + 1))
        done <<<"$extra"
    fi
}

compare_inventory runtime "$RUNTIME_OWNER" "$TMP/runtime.expected" "$TMP/runtime.actual"
compare_inventory relay "$RELAY_OWNER" "$TMP/relay.expected" "$TMP/relay.actual"
compare_inventory capacity "$CAPACITY_OWNER" "$TMP/capacity.expected" "$TMP/capacity.actual"

while IFS=$'\t' read -r owner case_id; do
    count=$(grep -Ec "^[[:space:]]*(async[[:space:]]+)?fn[[:space:]]+${case_id}[[:space:]]*\\(" \
        "$ROOT/$owner" || true)
    if [[ $count -ne 1 ]]; then
        printf 'P11 C04 test case must have one exact function definition in %s: %s (found %d)\n' \
            "$owner" "$case_id" "$count" >&2
        failures=$((failures + 1))
    fi
done < <("$0" --requirements)

if ((failures != 0)); then
    printf 'P11 C04 upgrade test inventory failed with %d error(s)\n' "$failures" >&2
    exit 1
fi

printf 'P11 C04 upgrade test inventory passed (203 exact owner/case pairs across runtime, relay, and capacity)\n'
