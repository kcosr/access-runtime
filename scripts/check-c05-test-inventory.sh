#!/usr/bin/env bash
set -euo pipefail

SHARED_ROOT=${C05_TEST_INVENTORY_SHARED_ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}
CHECKER_MANIFEST=${C05_TEST_INVENTORY_CHECK_MANIFEST:-"$SHARED_ROOT/Cargo.toml"}
CHECKER_BIN=${C05_TEST_INVENTORY_CHECK_BIN:-}
PRODUCT_ROOT=${C05_TEST_INVENTORY_PRODUCT_ROOT:-}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/c05-test-inventory.XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT INT TERM

declare -a required_roots=()
declare -a required_owners=()
declare -a required_cases=()

register_cases() {
    local root_kind=$1 owner=$2
    shift 2
    if (($# == 0)); then
        printf 'P11 C05 test owner is vacuous: %s:%s\n' "$root_kind" "$owner" >&2
        exit 1
    fi
    local case_id
    for case_id in "$@"; do
        required_roots+=("$root_kind")
        required_owners+=("$owner")
        required_cases+=("$case_id")
    done
}

# Shared listener lifecycle, socket adoption, transport selection, and TLS/MITM.
register_cases shared crates/http-access-runtime/src/listener.rs \
    accept_failures_have_exact_retry_backoff_and_terminal_classes \
    caller_deadline_aborts_and_joins_every_connection_task \
    cancelled_listener_shutdown_retains_join_owner_until_retry \
    loopback_peer_is_local_without_snapshot_membership \
    explicit_accept_never_resolves_original_destination \
    last_preflight_failure_never_publishes_an_earlier_listener \
    listener_bundle_missing_tls_assets_closes_socket_without_publication \
    listener_bundle_readiness_publishes_after_all_supervisors_register \
    listener_bundle_rejects_mode_specific_tls_protocol_mismatch \
    listener_bundle_validation_failure_closes_every_socket_without_publication \
    listener_config_preserves_protocol_timeout_and_connect_contracts \
    listener_start_preflight_failure_closes_every_socket_before_adoption \
    listener_start_requires_a_current_tokio_runtime \
    local_fact_failure_precedes_original_destination_and_conversion \
    mitm_transport_session_round_trip_has_no_raw_extraction \
    observer_panic_cannot_leave_failed_listener_ready \
    original_destination_failure_prevents_tokio_conversion \
    original_destination_is_resolved_once_before_tokio_conversion \
    permit_precedes_accept_and_adopted_facts_precede_dispatch \
    shutdown_closes_admission_then_joins_graceful_connections \
    shutdown_is_signalled_before_connection_drain \
    terminal_handler_failure_and_panic_are_observed

register_cases shared crates/http-access-runtime/src/connection_transport.rs \
    authority_evidence_is_exact_and_debug_is_redacted \
    dual_plaintext_selects_http1_and_replays_consumed_bytes \
    dual_plaintext_selects_http2_and_replays_the_complete_preface \
    partial_http2_preface_obeys_the_original_absolute_deadline \
    prepared_connect_selects_alpn_binds_target_and_does_not_reset_deadline \
    shutdown_wins_over_stalled_protocol_selection \
    static_tls_selects_exact_alpn_and_shutdown_cancels_a_stalled_handshake \
    transparent_tls_retains_canonical_sni_and_exact_destination_port

# The complete moved raw HTTP/1 parser/validator family.
register_cases shared crates/http-access-runtime/src/http1/framing.rs \
    bounded_resume_still_validates_truncation_and_rejects_retrograde_limit \
    buffered_small_chunks_do_not_trigger_quadratic_movement \
    checked_chunk_framing_accepts_extensions_and_rejects_trailers \
    chunk_line_limit_and_size_overflow_are_rejected \
    chunked_prefix_boundary_at_chunk_end_defers_terminal_metadata \
    chunked_prefix_boundary_inside_data_leaves_buffered_suffix_unexposed \
    close_delimited_prefix_boundary_resumes_to_eof \
    content_length_and_close_delimited_framing_are_incremental \
    content_length_prefix_boundary_is_cumulative_across_fragmented_input \
    exact_chunk_line_limit_survives_fragmented_crlf \
    exact_content_length_prefix_pauses_before_terminal_completion \
    malformed_and_truncated_framing_errors_are_exact \
    repeated_chunk_line_scanning_is_linear_when_fragmented

register_cases shared crates/http-access-runtime/src/http1/head.rs \
    acknowledgement_response_rejection_matrix_is_exact \
    json_request_contract_framing_and_parser_bounds \
    control_parser_head_reclamation_is_exact \
    exact_limit_head_scanning_is_linear_when_fragmented \
    incomplete_head_scan_survives_lazy_store_compaction \
    request_anti_smuggling_and_metadata_matrix_is_exact \
    request_head_limits_accept_exact_boundaries_and_reject_one_more \
    request_target_debug_output_elides_wire_bytes \
    response_without_explicit_length_is_close_delimited \
    webhook_acknowledgement_head_and_framing_are_bounded

register_cases shared crates/http-access-runtime/src/http1/ingress.rs \
    closing_first_request_never_exposes_a_pipelined_second_head \
    deferred_close_blocks_pipelined_head_until_response_owner_drops \
    connection_token_match_survives_stream_and_cr_boundaries \
    content_length_body_larger_than_the_buffer_streams_incrementally \
    eof_after_released_head_prefix_is_incomplete \
    large_connection_and_upgrade_fields_stream_with_exact_classification \
    large_opaque_bytes_wait_for_an_explicit_switch_disposition \
    large_pipelined_request_waits_without_filling_the_validation_buffer \
    malformed_and_obs_folded_trailers_are_rejected \
    ordinary_field_larger_than_the_replay_buffer_streams_before_head_completion \
    ordinary_ticket_rejects_switch_protocol_disposition \
    pipelined_chunked_trailers_leave_the_next_head_gated_and_exact \
    service_close_interrupts_an_incomplete_declared_body \
    switch_requests_reject_declared_body_framing \
    trailer_section_larger_than_the_buffer_streams_complete_fields \
    validated_cl0_head_is_replayed_before_boundary_gating \
    validator_consumes_the_shared_raw_h1_corpus \
    validator_rejects_both_cl_te_orders_and_accepts_http10

register_cases shared crates/http-access-runtime/src/http1/store.rs \
    bytewise_reclamation_zeroization_work_is_linear \
    caller_selected_capacity_preserves_minimum_protocol_head_space \
    parser_store_allocation_capacity_and_complete_wipe_are_exact \
    parser_store_reclamation_wipes_every_nonretained_byte \
    parser_store_rejects_capacity_and_reclamation_overflow

# Concrete Hyper adapters, checked facts, and decoded H2 conformance.
register_cases shared crates/http-access-runtime/src/concrete_http/authority.rs \
    connect_outer_and_inner_use_shared_checked_identity \
    explicit_modes_are_supplied_exactly_and_rebuild_canonical_target \
    hyper_adapter_conforms_to_the_committed_authority_corpus \
    reconciliation_failure_does_not_mutate_request \
    transparent_https_uses_checked_sni_and_destination_port

register_cases shared crates/http-access-runtime/src/concrete_http/facts.rs \
    assembly_produces_one_complete_checked_facts_value \
    body_metadata_distinguishes_none_zero_length_length_chunked_and_h2 \
    body_metadata_rejects_ambiguous_duplicate_and_invalid_framing \
    neutral_headers_sort_names_and_preserve_duplicate_value_order \
    product_headers_preserve_duplicate_value_order \
    upgrade_intent_distinguishes_websocket_and_other_protocols \
    versions_and_extension_methods_are_checked

register_cases shared crates/http-access-runtime/src/concrete_http/headers.rs \
    ingress_adapter_preserves_body_extensions_and_upgrade_owner \
    neutral_product_conversion_preserves_duplicate_order

register_cases shared crates/http-access-runtime/src/raw_h2_conformance.rs \
    accepted_fields_body_and_trailers_survive_fact_materialization \
    raw_h2_suite_matches_the_decoded_product_boundary

register_cases shared crates/http-access-runtime/src/h2_stream_cancellation.rs \
    cancelled_h2_shutdown_retains_coordinator_join_owner_until_retry \
    forced_h2_task_set_drop_aborts_coordinator_and_children \
    h2_stream_cancellation_is_stream_local_and_joined \
    h2_stream_task_panic_is_reported_by_the_owner \
    h2_stream_token_is_the_forwarding_downstream_abort_capability

register_cases shared crates/http-access-runtime/src/forwarding_executor.rs \
    h2_header_list_authority_accepts_exact_trailer_allocation \
    h2_header_list_authority_rejects_trailer_allocation_one_over \
    raw_http1_origin_trailers_retain_global_order_on_downstream_wire \
    upstream_h2_forbidden_trailer_never_reaches_h1_wire

register_cases shared crates/http-access-runtime/src/forwarding_response.rs \
    h1_forbidden_response_trailers_fail_before_publication \
    h2_forbidden_response_trailers_fail_before_h1_publication \
    h2_trailer_semantic_limits_cover_zero_tiny_and_exact_boundaries \
    h2_trailer_semantic_limits_reject_count_and_logical_byte_one_over

# Shared HTTP serving, CONNECT/MITM publication, response framing, and upgrades.
register_cases shared crates/http-access-runtime/src/http_serving.rs \
    ambiguous_body_framing_is_rejected_before_factory_preparation \
    cancelled_connect_plan_still_publishes_success_head_before_eof \
    closing_empty_and_head_responses_publish_head_before_eof \
    connect_disposition_failure_prevents_handoff_and_success_publication \
    connect_publishes_only_after_identity_preparation_and_serves_recursive_h1 \
    connect_tls_handshake_uses_the_prepublication_absolute_deadline \
    denied_h1_upgrade_publishes_non_switching_local_response \
    exact_empty_local_connect_success_reaches_mitm_preparation \
    h2_client_eof_remains_connection_local \
    h2_connect_is_denied_independently_of_h1_connect_policy \
    h2_local_close_decision_cancels_only_the_current_stream \
    h2_local_close_resets_only_the_unread_stream_and_preserves_sibling \
    h2_request_task_panic_escalates_through_listener_supervision \
    internal_upgrade_failure_marks_the_connection_for_listener_escalation \
    malformed_input_and_client_eof_remain_connection_local \
    nested_connect_is_denied_on_the_recursive_tls_connection \
    nested_connect_is_rejected_before_factory_preparation \
    nonempty_or_closing_local_connect_success_is_rejected_before_mitm_preparation \
    outer_connect_forward_terminal_is_rejected_before_forwarding_preparation \
    outer_connect_rejects_nonempty_framing_before_factory_preparation \
    owned_recursive_task_panic_escalates_as_service_failure \
    raw_h1_upgrade_classification_matches_validation_contract \
    ready_shutdown_terminalizes_a_preloaded_upgrade_handoff \
    request_dispatch_reconciles_frames_sanitizes_and_executes_local_response \
    shutdown_joins_an_active_recursive_connect_session \
    upgrade_ticket_claim_failure_publishes_bad_request_head_before_eof

register_cases shared crates/http-access-runtime/src/downstream_response.rs \
    body_owner_survives_terminal_eof_until_hyper_drops_body \
    body_chunk_buf_retains_forwarding_delivery_lifetime \
    forwarded_failure_cancels_only_current_h2_stream \
    h1_content_length_overshoot_fails_before_final_chunk_publication \
    h1_content_length_undershoot_fails \
    suppressed_and_exact_empty_responses_retain_owner_until_head_body_drop \
    h1_chunked_response_publishes_trailers \
    h1_drains_trailers_before_reuse \
    h1_final_chunk_waits_for_eof_and_trailer_validation \
    h2_preserves_response_trailers \
    local_runtime_response_streams_through_the_private_adapter \
    opaque_owner_drops_with_abandoned_body \
    opaque_owner_survives_h2_data_eof_until_trailer_completion \
    opaque_owner_survives_head_and_final_chunk_until_terminal_eof \
    suppression_and_content_length_matrix_matches_downstream_contract

register_cases shared crates/http-access-runtime/src/http_upgrade.rs \
    committed_downstream_failure_ignores_expired_request_deadline_and_releases_owners \
    failed_upstream_upgrade_aborts_and_releases_every_owner_before_commit \
    finite_shutdown_cancels_pending_http_upgrade_without_abandonment \
    h2_and_intent_policy_mismatch_fail_before_admission \
    handshake_task_failure_is_reported_as_internal_failure \
    invalid_switching_headers_join_driver_and_release_every_owner \
    ordinary_non_switching_response_preserves_sidecar_owner \
    panic_after_upgrade_extraction_aborts_transport_and_reports_internal_failure \
    precommit_upstream_upgrade_wait_obeys_absolute_deadline \
    request_wait_drop_cancels_and_releases_precommit_handshake \
    shutdown_before_body_drop_still_publishes_switching_head_before_eof \
    shutdown_winning_before_commit_cleans_the_returned_entry_plan_exactly_once

register_cases shared crates/http-access-runtime/src/standalone_body.rs \
    deferred_budget_must_be_activated_before_ingress_body_polling \
    opaque_body_splits_frames_and_copies_trailers_into_the_runtime_budget

register_cases shared crates/http-access-runtime/src/standalone_boundary.rs \
    boundary_values_are_send_and_factory_is_object_safe \
    factory_preparation_selects_one_local_pipeline_terminal \
    ordinary_header_value_remains_private_until_factory_partition

register_cases shared crates/http-access-runtime/src/managed_executor.rs \
    managed_executor_rejects_upgrades_without_listener_handshake_authority

# Product listener/lifecycle topology. Removed ingress/parent modules are
# restored as live end-to-end topology cases in the activation runner.
product_runner=src/activation/runner.rs
product_listener_lifecycle=src/activation/runner_listener_lifecycle_tests.rs
register_cases product "$product_listener_lifecycle" \
    explicit_https_shutdown_closes_idle_keep_alive_connection \
    explicit_https_shutdown_interrupts_stalled_client_hello \
    provider_effects_and_release_corpus_covers_all_five_ingress_modes \
    proxy_listener_cannot_reach_control_callback \
    proxy_listener_cannot_reach_itself \
    unbounded_shutdown_finishes_at_the_finite_request_deadline \
    cleartext_supervisor_joins_and_releases_its_prebound_socket \
    explicit_https_uses_prebound_socket_static_identity_and_exact_alpn \
    transparent_https_closes_a_stalled_client_hello_at_the_handshake_deadline \
    transparent_https_uses_sni_and_original_destination_port \
    transparent_https_rejects_sni_and_host_authority_mismatch_through_listener \
    terminal_supervisor_panic_is_observed_promptly \
    transparent_https_forwards_through_https_acl_proxy_parent \
    static_owner_closes_and_joins_runtime_owned_upgrade_tasks

register_cases product src/activation/static_resources.rs \
    preparation_reserves_every_configured_listener_and_is_one_shot \
    later_proxy_bind_failure_releases_earlier_sockets \
    control_adoption_failure_releases_all_prebound_sockets \
    shutdown_releases_prepared_but_unstarted_proxy_sockets \
    construction_does_not_bind_configured_sockets \
    static_shutdown_deadline_detaches_blocked_credential_io

register_cases product src/runtime/tests.rs \
    new_work_admission_closes_before_generation_drain_and_final_shutdown \
    static_shutdown_releases_generation_retention_before_retirement_finishes \
    concurrent_shutdown_callers_close_new_work_admission_once \
    new_work_gate_and_publication_serialize_before_shutdown_transition \
    shutdown_wins_blocked_reload_and_cleans_candidate_before_active \
    shutdown_wins_during_initial_activation_and_prevents_publication \
    publication_winner_is_the_generation_shutdown_drains \
    live_upgrade_reload_retires_generation_and_releases_terminal_once

# Product H1/H2, CONNECT/MITM, response, and upgrade integration topology.
# Raw framing, H2 reset/watchdog behavior, TLS/SNI mechanics, response shaping,
# and relay mechanics are intentionally satisfied only by the shared owners
# above; the product retains configuration, provider, credential, capture,
# parent, reload, and process-level round-trip coverage.
register_cases product "$product_runner" \
    connect_mitm_opaque_upgrade_round_trip_uses_generated_ca \
    connect_mitm_shutdown_joins_pending_tunnel_and_releases_listener \
    upgrade_requires_explicit_rule_opt_in_before_origin_connect \
    opted_in_opaque_upgrade_relays_both_directions_and_releases_runtime \
    upstream_non_switching_response_remains_an_ordinary_http_response \
    downstream_cancellation_after_accepted_101_releases_committed_upgrade_once \
    upgrade_admission_saturation_rejects_before_second_origin_connect \
    terminal_listener_failure_is_observed_and_coordinated_shutdown_joins_once

register_cases product src/activation/runner_protocol_parity_tests.rs \
    http10_requests_reach_policy_in_all_five_ingress_modes \
    http2_process_provider_equivalence_covers_all_five_ingress_modes \
    cleartext_h2_idle_connection_releases_admission_for_waiting_client \
    cleartext_h2_prior_knowledge_translation_and_stream_local_body_failure \
    transparent_http_h2_prior_knowledge_forwards_canonical_origin_request \
    explicit_https_negotiates_http2_and_serves_an_http2_request \
    transparent_https_negotiates_http2_and_serves_an_http2_request \
    concurrent_http2_streams_keep_mixed_allow_and_deny_decisions_isolated \
    cleartext_connection_admission_and_h1_head_deadline_are_bounded \
    explicit_https_ordinary_forwarding_succeeds_over_http1_and_http2

register_cases product src/activation/runner_connect_mitm_tests.rs \
    connect_deny_policy_returns_forbidden_without_mitm_activation \
    connect_mitm_forwards_inner_request_and_rejects_nested_connect \
    connect_mitm_outer_tunnel_omits_global_origin_credentials \
    connect_mitm_inner_h2_alpn_forwards_canonical_origin_request \
    connect_mitm_websocket_strips_unsafe_compression_and_redacts \
    connect_mitm_websocket_denies_unsafe_compression_before_origin_dial \
    connect_mitm_websocket_malformed_extensions_strip_denies_before_origin_dial \
    connect_mitm_websocket_rejects_unsafe_origin_extension_before_101 \
    connect_mitm_websocket_redacts_safe_no_context_compression \
    connect_mitm_rejects_listener_loop_before_200 \
    explicit_https_listener_supports_http1_connect_mitm \
    connect_mitm_closes_stalled_client_hello_at_listener_deadline \
    connect_tunnel_retains_connection_admission_until_terminal_join

register_cases product src/activation/runner_response_parity_tests.rs \
    ordinary_forwarding_preserves_response_trailers_end_to_end \
    h2_origin_repeated_response_trailers_survive_product_forwarding \
    provider_denials_close_before_a_pipelined_request_can_execute \
    fixed_policy_denial_and_upstream_failure_wire_response_corpus \
    ordinary_response_admission_saturates_before_origin_connect_and_releases

register_cases product src/activation/runner_parent_proxy_tests.rs \
    unprotected_websocket_relays_through_https_acl_proxy_parent \
    protected_websocket_redacts_client_message_through_https_acl_proxy_parent

# Conservative product cross-boundary cases remain required until replaced by
# narrower topology tests; they cannot be satisfied by shared unit tests.
register_cases product "$product_runner" \
    capture_only_decoding_preserves_upstream_content_coding \
    capture_redaction_failure_is_observation_only \
    normalized_http_body_forwards_identity_without_recompression \
    normalized_http_body_removes_stale_coding_and_length

register_cases product src/activation/runner_parent_proxy_tests.rs \
    production_compressed_telemetry_body_compatibility

register_cases product src/proxy/private_fields.rs \
    standalone_ingress_atomically_binds_method_version_framing_and_upgrade_transport \
    standalone_connect_ingress_atomically_binds_empty_facts_and_tunnel_transport \
    ordinary_ingress_partitions_authorization_and_custom_internal_before_neutralization \
    outer_connect_partitions_sensitive_values_before_neutralization \
    prepartition_consumes_nominated_sensitive_fields_and_preserves_valid_upgrade_control \
    h2_invalid_te_remains_for_shared_validation_after_prepartition \
    connection_nominated_partition_owners_are_removed_before_connect_extraction \
    ordinary_proxy_authorization_presence_is_retained_but_value_never_becomes_neutral \
    connect_proxy_authorization_presence_is_retained_but_value_never_becomes_neutral \
    ordinary_raw_projection_bounds_precede_internal_partition \
    connect_raw_projection_bounds_precede_internal_partition \
    standalone_connect_ingress_rejects_wrong_mode_target_framing_or_body

register_cases product src/control/tls_identity.rs \
    control_tls_identity_loads_valid_material \
    control_tls_identity_rejects_missing_and_empty_materials \
    control_tls_identity_rejects_malformed_private_key_pem \
    control_tls_identity_rejects_malformed_certificate_pem \
    control_tls_identity_rejects_mismatched_certificate_and_private_key

if [[ ${1:-} == --requirements ]]; then
    (($# == 1)) || {
        printf 'usage: %s [--requirements | --shared-only | --product-root PATH]\n' "$0" >&2
        exit 2
    }
    for index in "${!required_cases[@]}"; do
        printf '%s\t%s\t%s\n' \
            "${required_roots[$index]}" "${required_owners[$index]}" "${required_cases[$index]}"
    done
    exit 0
fi

shared_only=false
if [[ ${1:-} == --shared-only ]]; then
    (($# == 1)) || {
        printf 'usage: %s [--requirements | --shared-only | --product-root PATH]\n' "$0" >&2
        exit 2
    }
    shared_only=true
elif [[ ${1:-} == --product-root ]]; then
    (($# == 2)) || {
        printf 'usage: %s [--requirements | --shared-only | --product-root PATH]\n' "$0" >&2
        exit 2
    }
    PRODUCT_ROOT=$2
elif (($# != 0)); then
    printf 'usage: %s [--requirements | --shared-only | --product-root PATH]\n' "$0" >&2
    exit 2
fi

if [[ $shared_only == false && -z $PRODUCT_ROOT ]]; then
    printf 'P11 C05 product root is required; pass --product-root PATH or set C05_TEST_INVENTORY_PRODUCT_ROOT\n' >&2
    exit 2
fi

inventory_roots=(shared)
if [[ $shared_only == false ]]; then
    inventory_roots+=(product)
fi

case_is_active() {
    [[ $shared_only == false || $1 == shared ]]
}

root_path() {
    case $1 in
        shared) printf '%s' "$SHARED_ROOT" ;;
        product) printf '%s' "$PRODUCT_ROOT" ;;
        *) printf 'unknown P11 C05 root kind: %s\n' "$1" >&2; exit 1 ;;
    esac
}

inventory_name() {
    printf '%s__%s' "$1" "$2" | tr '/.' '__'
}

declare -a audited_roots=()
declare -a audited_owners=()

add_audited_owner() {
    local root_kind=$1 owner=$2
    key="$root_kind:$owner"
    local seen=false audited_index
    for audited_index in "${!audited_owners[@]}"; do
        if [[ ${audited_roots[$audited_index]}:${audited_owners[$audited_index]} == "$key" ]]; then
            seen=true
            break
        fi
    done
    if [[ $seen == false ]]; then
        audited_roots+=("$root_kind")
        audited_owners+=("$owner")
    fi
}

for index in "${!required_cases[@]}"; do
    case_is_active "${required_roots[$index]}" || continue
    add_audited_owner "${required_roots[$index]}" "${required_owners[$index]}"
done

# Scan every Rust test owner so required IDs cannot hide in an unlisted file.
for root_kind in "${inventory_roots[@]}"; do
    root=$(root_path "$root_kind")
    while IFS= read -r -d '' path; do
        add_audited_owner "$root_kind" "${path#"$root/"}"
    done < <(
        find "$root" \
            \( -path "$root/target" -o -path "$root/third_party" -o -path "$root/vendor" -o -path "$root/.git" \) -prune \
            -o -type f -name '*.rs' -print0
    )
done

if [[ -z $CHECKER_BIN ]]; then
    cargo build --quiet --locked --manifest-path "$CHECKER_MANIFEST" -p pipeline-ownership-check
    checker_target=${CARGO_TARGET_DIR:-"$(dirname -- "$CHECKER_MANIFEST")/target"}
    CHECKER_BIN="$checker_target/debug/pipeline-ownership-check"
fi
[[ -x $CHECKER_BIN ]] || {
    printf 'P11 C05 AST inventory checker is not executable: %s\n' "$CHECKER_BIN" >&2
    exit 1
}

for index in "${!audited_owners[@]}"; do
    root_kind=${audited_roots[$index]}
    owner=${audited_owners[$index]}
    root=$(root_path "$root_kind")
    output="$TMP/$(inventory_name "$root_kind" "$owner")"
    if [[ -f $root/$owner ]]; then
        "$CHECKER_BIN" inventory "$root" "$owner" >"$output"
    else
        : >"$output"
    fi
done

declare -A case_locations=()
for index in "${!audited_owners[@]}"; do
    root_kind=${audited_roots[$index]}
    owner=${audited_owners[$index]}
    inventory="$TMP/$(inventory_name "$root_kind" "$owner")"
    while IFS= read -r case_id; do
        [[ -n $case_id ]] || continue
        case_locations[$case_id]+=" $root_kind:$owner"
    done <"$inventory"
done

failures=0
active_case_count=0
for index in "${!required_cases[@]}"; do
    expected_root=${required_roots[$index]}
    case_is_active "$expected_root" || continue
    active_case_count=$((active_case_count + 1))
    expected_owner=${required_owners[$index]}
    case_id=${required_cases[$index]}
    found_expected=false
    found_elsewhere=()
    for location in ${case_locations[$case_id]-}; do
        if [[ $location == "$expected_root:$expected_owner" ]]; then
            found_expected=true
        else
            found_elsewhere+=("$location")
        fi
    done

    if [[ $found_expected == false ]]; then
        if ((${#found_elsewhere[@]} != 0)); then
            printf 'wrong owner for P11 C05 test case: %s (expected %s:%s, found %s)\n' \
                "$case_id" "$expected_root" "$expected_owner" "${found_elsewhere[*]}" >&2
        else
            printf 'missing P11 C05 test case in %s:%s: %s\n' \
                "$expected_root" "$expected_owner" "$case_id" >&2
        fi
        failures=$((failures + 1))
        continue
    fi

    if ((${#found_elsewhere[@]} != 0)); then
        printf 'duplicate owner for P11 C05 test case: %s (expected only %s:%s, also found %s)\n' \
            "$case_id" "$expected_root" "$expected_owner" "${found_elsewhere[*]}" >&2
        failures=$((failures + 1))
    fi

    root=$(root_path "$expected_root")
    count=$(grep -Ec "^[[:space:]]*(async[[:space:]]+)?fn[[:space:]]+${case_id}[[:space:]]*\\(" \
        "$root/$expected_owner" || true)
    if [[ $count -ne 1 ]]; then
        printf 'P11 C05 test case must have one exact function definition in %s:%s: %s (found %d)\n' \
            "$expected_root" "$expected_owner" "$case_id" "$count" >&2
        failures=$((failures + 1))
    fi
done

obsolete=listener_bundle_start_failure_joins_adopted_and_closes_unadopted
for location in ${case_locations[$obsolete]-}; do
    printf 'obsolete post-adoption P11 C05 test ID is forbidden in %s: %s\n' \
        "$location" "$obsolete" >&2
    failures=$((failures + 1))
done

if ((failures != 0)); then
    printf 'P11 C05 test inventory failed with %d ownership error(s)\n' "$failures" >&2
    exit 1
fi

load_built_test_list() {
    local root_kind=$1 output=$2 override root
    root=$(root_path "$root_kind")
    case $root_kind in
        shared) override=${C05_TEST_INVENTORY_SHARED_TEST_LIST:-} ;;
        product) override=${C05_TEST_INVENTORY_PRODUCT_TEST_LIST:-} ;;
    esac
    if [[ -n $override ]]; then
        cp -- "$override" "$output"
    elif [[ $root_kind == shared ]]; then
        cargo test --quiet --locked --manifest-path "$root/Cargo.toml" \
            --workspace --all-targets --all-features -- --list >"$output"
    else
        cargo test --quiet --locked --manifest-path "$root/Cargo.toml" \
            --all-targets --all-features -- --list >"$output"
    fi
}

for root_kind in "${inventory_roots[@]}"; do
    load_built_test_list "$root_kind" "$TMP/$root_kind-built-tests"
done
for index in "${!required_cases[@]}"; do
    root_kind=${required_roots[$index]}
    case_is_active "$root_kind" || continue
    case_id=${required_cases[$index]}
    built="$TMP/$root_kind-built-tests"
    if ! awk -v case_id="$case_id" '
        $0 == case_id ": test" || index($0, "::" case_id ": test") > 0 { found = 1 }
        END { exit(found ? 0 : 1) }
    ' "$built"; then
        printf 'P11 C05 test case is not built in the release feature-set inventory: %s:%s:%s\n' \
            "$root_kind" "${required_owners[$index]}" "$case_id" >&2
        failures=$((failures + 1))
    fi
done

if ((failures != 0)); then
    printf 'P11 C05 test inventory failed with %d build-linkage error(s)\n' "$failures" >&2
    exit 1
fi

if [[ $shared_only == true ]]; then
    printf 'P11 C05 shared test inventory passed (%d exact shared owner-case triples)\n' \
        "$active_case_count"
else
    printf 'P11 C05 test inventory passed (%d exact shared/product owner-case triples)\n' \
        "$active_case_count"
fi
