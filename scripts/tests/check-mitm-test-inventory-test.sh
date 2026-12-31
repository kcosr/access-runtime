#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/mitm-inventory-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/baseline"
mkdir -p "$BASELINE/scripts"
cp "$SOURCE_ROOT/scripts/check-mitm-test-inventory.sh" "$BASELINE/scripts/"

requirements="$TEST_ROOT/requirements.tsv"
"$BASELINE/scripts/check-mitm-test-inventory.sh" --requirements >"$requirements"
if [[ ! -s $requirements ]]; then
    printf 'P11 MITM synthetic requirements are vacuous\n' >&2
    exit 1
fi
tls_owner=crates/http-access-mitm/src/tls.rs
for c03_case in \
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
do
    if ! grep -Fxq -- "$tls_owner"$'\t'"$c03_case" "$requirements"; then
        printf 'C03 MITM test lacks its exact tls.rs requirement: %s\n' \
            "$c03_case" >&2
        exit 1
    fi
done
if [[ $(wc -l <"$requirements") -ne 68 ]]; then
    printf 'P11 MITM synthetic requirements must contain exactly 68 pairs\n' >&2
    exit 1
fi

while IFS=$'\t' read -r owner case_id; do
    source_file="$BASELINE/$owner"
    if [[ ! -e $source_file ]]; then
        mkdir -p "$(dirname -- "$source_file")"
        printf '%s\n' '#[cfg(test)]' 'mod tests {' >"$source_file"
    fi
    printf '    #[tokio::test]\n    async fn %s() {}\n' "$case_id" \
        >>"$source_file"
done <"$requirements"

while IFS= read -r source_file; do
    printf '%s\n' '}' >>"$source_file"
done < <(find "$BASELINE" -type f -name '*.rs' -print)

runner() {
    MITM_TEST_INVENTORY_ROOT=$1 \
    MITM_TEST_INVENTORY_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
        "$1/scripts/check-mitm-test-inventory.sh"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'P11 C01-C03 MITM test inventory passed (68 exact owner/case pairs)' \
    "$TEST_ROOT/pass.log"

expect_failure() {
    local root=$1
    local description=$2
    local expected=$3
    if runner "$root" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    if ! grep -Fq -- "$expected" "$TEST_ROOT/failure.log"; then
        printf '%s failed for the wrong reason; expected: %s\n' \
            "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    fi
}

missing="$TEST_ROOT/missing"
cp -R "$BASELINE" "$missing"
while IFS=$'\t' read -r owner case_id; do
    sed -i "s/fn ${case_id}()/fn removed_${case_id}()/" "$missing/$owner"
done <"$requirements"
if runner "$missing" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'all missing MITM cases were accepted\n' >&2
    exit 1
fi
while IFS=$'\t' read -r owner case_id; do
    expected="missing P11 MITM test case in $owner: $case_id"
    if ! grep -Fq -- "$expected" "$TEST_ROOT/failure.log"; then
        printf 'missing-case mutation did not report: %s\n' "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    fi
done <"$requirements"

renamed="$TEST_ROOT/renamed"
cp -R "$BASELINE" "$renamed"
sed -i \
    's/fn generated_ca_concurrent_processes_publish_one_generation()/fn renamed_concurrent_generation_case()/' \
    "$renamed/crates/http-access-mitm/src/generated_storage.rs"
expect_failure "$renamed" 'renamed MITM case' \
    'missing P11 MITM test case in crates/http-access-mitm/src/generated_storage.rs: generated_ca_concurrent_processes_publish_one_generation'

prefixed="$TEST_ROOT/prefixed"
cp -R "$BASELINE" "$prefixed"
case_id=tls_versions_accept_12_and_13_and_reject_older
sed -i "s/fn ${case_id}()/fn prefixed_${case_id}()/" "$prefixed/$tls_owner"
expect_failure "$prefixed" 'prefixed C03 MITM case' \
    "missing P11 MITM test case in $tls_owner: $case_id"

suffixed="$TEST_ROOT/suffixed"
cp -R "$BASELINE" "$suffixed"
case_id=alpn_exact_h1_h2_dual_no_alpn_and_unknown
sed -i "s/fn ${case_id}()/fn ${case_id}_suffixed()/" "$suffixed/$tls_owner"
expect_failure "$suffixed" 'suffixed C03 MITM case' \
    "missing P11 MITM test case in $tls_owner: $case_id"

aliased="$TEST_ROOT/aliased"
cp -R "$BASELINE" "$aliased"
case_id=canonical_sni_dns_ip_and_mismatch_matrix
sed -i "s/fn ${case_id}()/fn aliased_canonical_sni_case()/" "$aliased/$tls_owner"
sed -i "/^}$/i\\    use aliased_canonical_sni_case as ${case_id};" "$aliased/$tls_owner"
expect_failure "$aliased" 'aliased C03 MITM case' \
    "missing P11 MITM test case in $tls_owner: $case_id"

unannotated="$TEST_ROOT/unannotated"
cp -R "$BASELINE" "$unannotated"
case_id=managed_signer_process_round_trip_transfers_no_ca_private_key
sed -i "/#\[tokio::test\]/{N;s/#\[tokio::test\]\n    async fn ${case_id}()/async fn ${case_id}()/;}" \
    "$unannotated/fixtures/consumer-harness/managed/tests/process_signer.rs"
expect_failure "$unannotated" 'unannotated MITM helper with a required name' \
    "missing P11 MITM test case in fixtures/consumer-harness/managed/tests/process_signer.rs: $case_id"

wrong_owner="$TEST_ROOT/wrong-owner"
cp -R "$BASELINE" "$wrong_owner"
case_id=leaf_manifest_ca_rotation_resets_only_valid_foreign_state
sed -i "/fn ${case_id}()/d" \
    "$wrong_owner/crates/http-access-mitm/src/leaf_storage.rs"
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" \
    "$wrong_owner/crates/http-access-mitm/src/storage.rs"
expect_failure "$wrong_owner" 'wrong MITM owner' \
    "wrong owner for P11 MITM test case: $case_id (expected crates/http-access-mitm/src/leaf_storage.rs, found crates/http-access-mitm/src/storage.rs)"

missing_tls_family="$TEST_ROOT/missing-tls-family"
cp -R "$BASELINE" "$missing_tls_family"
while IFS=$'\t' read -r owner case_id; do
    [[ $owner == "$tls_owner" ]] || continue
    sed -i "s/fn ${case_id}()/fn removed_${case_id}()/" \
        "$missing_tls_family/$owner"
done <"$requirements"
if runner "$missing_tls_family" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'missing tls.rs MITM family was accepted\n' >&2
    exit 1
fi
while IFS=$'\t' read -r owner case_id; do
    [[ $owner == "$tls_owner" ]] || continue
    grep -Fq -- "missing P11 MITM test case in $tls_owner: $case_id" \
        "$TEST_ROOT/failure.log" || {
        printf 'missing tls.rs family case was not reported: %s\n' "$case_id" >&2
        exit 1
    }
done <"$requirements"

wrong_tls_family="$TEST_ROOT/wrong-tls-family"
cp -R "$BASELINE" "$wrong_tls_family"
while IFS=$'\t' read -r owner case_id; do
    [[ $owner == "$tls_owner" ]] || continue
    sed -i "s/fn ${case_id}()/fn moved_${case_id}()/" \
        "$wrong_tls_family/$owner"
    sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" \
        "$wrong_tls_family/crates/http-access-mitm/src/manager.rs"
done <"$requirements"
if runner "$wrong_tls_family" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'wrong-owner tls.rs MITM family was accepted\n' >&2
    exit 1
fi
while IFS=$'\t' read -r owner case_id; do
    [[ $owner == "$tls_owner" ]] || continue
    expected="wrong owner for P11 MITM test case: $case_id (expected $tls_owner, found crates/http-access-mitm/src/manager.rs)"
    grep -Fq -- "$expected" "$TEST_ROOT/failure.log" || {
        printf 'wrong-owner tls.rs family case was not reported: %s\n' "$case_id" >&2
        exit 1
    }
done <"$requirements"

printf 'P11 MITM test inventory mutation tests passed\n'
