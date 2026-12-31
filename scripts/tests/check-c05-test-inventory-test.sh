#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/c05-inventory-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT INT TERM

BASELINE="$TEST_ROOT/baseline"
SHARED="$BASELINE/shared"
PRODUCT="$BASELINE/product"
mkdir -p "$SHARED/scripts" "$PRODUCT"
cp "$SOURCE_ROOT/scripts/check-c05-test-inventory.sh" "$SHARED/scripts/"

requirements="$TEST_ROOT/requirements.tsv"
"$SHARED/scripts/check-c05-test-inventory.sh" --requirements >"$requirements"
[[ $(wc -l <"$requirements") -eq 252 ]] || {
    printf 'P11 C05 synthetic requirements must contain exactly 252 triples\n' >&2
    exit 1
}
[[ $(grep -c '^shared' "$requirements") -eq 164 ]] || {
    printf 'P11 C05 synthetic requirements must contain exactly 164 shared triples\n' >&2
    exit 1
}
[[ $(grep -c '^product' "$requirements") -eq 88 ]] || {
    printf 'P11 C05 synthetic requirements must contain exactly 88 product triples\n' >&2
    exit 1
}
[[ $(sort -u "$requirements" | wc -l) -eq 252 ]] || {
    printf 'P11 C05 synthetic requirements contain duplicate triples\n' >&2
    exit 1
}

: >"$SHARED/built-tests"
: >"$PRODUCT/built-tests"

while IFS=$'\t' read -r root_kind owner case_id; do
    case $root_kind in
        shared) root=$SHARED; built=$SHARED/built-tests ;;
        product) root=$PRODUCT; built=$PRODUCT/built-tests ;;
        *) printf 'unknown synthetic root kind: %s\n' "$root_kind" >&2; exit 1 ;;
    esac
    file="$root/$owner"
    if [[ ! -e $file ]]; then
        mkdir -p "$(dirname -- "$file")"
        printf '%s\n' '#[cfg(test)]' 'mod tests {' >"$file"
    fi
    printf '    #[test]\n    fn %s() {}\n' "$case_id" >>"$file"
    printf 'synthetic::%s: test\n' "$case_id" >>"$built"
done <"$requirements"

while IFS=$'\t' read -r root_kind owner; do
    case $root_kind in
        shared) root=$SHARED ;;
        product) root=$PRODUCT ;;
    esac
    printf '%s\n' '}' >>"$root/$owner"
done < <(cut -f1,2 "$requirements" | sort -u)

runner() {
    local shared=$1 product=$2
    C05_TEST_INVENTORY_SHARED_ROOT=$shared \
    C05_TEST_INVENTORY_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
    C05_TEST_INVENTORY_SHARED_TEST_LIST="$shared/built-tests" \
    C05_TEST_INVENTORY_PRODUCT_TEST_LIST="$product/built-tests" \
        "$shared/scripts/check-c05-test-inventory.sh" --product-root "$product"
}

shared_runner() {
    local shared=$1
    C05_TEST_INVENTORY_SHARED_ROOT=$shared \
    C05_TEST_INVENTORY_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
    C05_TEST_INVENTORY_SHARED_TEST_LIST="$shared/built-tests" \
        "$shared/scripts/check-c05-test-inventory.sh" --shared-only
}

runner "$SHARED" "$PRODUCT" >"$TEST_ROOT/pass.log"
grep -Fq 'P11 C05 test inventory passed (252 exact shared/product owner-case triples)' \
    "$TEST_ROOT/pass.log"
shared_runner "$SHARED" >"$TEST_ROOT/shared-pass.log"
grep -Fq 'P11 C05 shared test inventory passed (164 exact shared owner-case triples)' \
    "$TEST_ROOT/shared-pass.log"

expect_failure() {
    local shared=$1 product=$2 description=$3 expected=$4
    if runner "$shared" "$product" >"$TEST_ROOT/failure.log" 2>&1; then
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

expect_shared_failure() {
    local shared=$1 description=$2 expected=$3
    if shared_runner "$shared" >"$TEST_ROOT/failure.log" 2>&1; then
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

copy_case() {
    local label=$1
    local root="$TEST_ROOT/$label"
    cp -R "$BASELINE" "$root"
    printf '%s' "$root"
}

listener_owner=crates/http-access-runtime/src/listener.rs
listener_case=listener_start_preflight_failure_closes_every_socket_before_adoption
product_runner=src/activation/runner.rs
product_lifecycle=src/activation/runner_listener_lifecycle_tests.rs
product_connect=src/activation/runner_connect_mitm_tests.rs
product_response=src/activation/runner_response_parity_tests.rs

removed_shared=$(copy_case removed-shared)
sed -i "s/fn ${listener_case}()/fn removed_${listener_case}()/" \
    "$removed_shared/shared/$listener_owner"
expect_failure "$removed_shared/shared" "$removed_shared/product" \
    'removed shared lifecycle ID' \
    "missing P11 C05 test case in shared:$listener_owner: $listener_case"

shared_only_removed=$(copy_case shared-only-removed)
sed -i "s/fn ${listener_case}()/fn removed_${listener_case}()/" \
    "$shared_only_removed/shared/$listener_owner"
expect_shared_failure "$shared_only_removed/shared" \
    'shared-only removed lifecycle ID' \
    "missing P11 C05 test case in shared:$listener_owner: $listener_case"

removed_product=$(copy_case removed-product)
product_case=capture_only_decoding_preserves_upstream_content_coding
sed -i "s/fn ${product_case}()/fn removed_${product_case}()/" \
    "$removed_product/product/$product_runner"
expect_failure "$removed_product/shared" "$removed_product/product" \
    'removed product topology ID' \
    "missing P11 C05 test case in product:$product_runner: $product_case"

obsolete=$(copy_case obsolete-id)
obsolete_id=listener_bundle_start_failure_joins_adopted_and_closes_unadopted
sed -i "s/fn ${listener_case}()/fn ${obsolete_id}()/" \
    "$obsolete/shared/$listener_owner"
expect_failure "$obsolete/shared" "$obsolete/product" \
    'obsolete post-adoption listener ID' \
    "obsolete post-adoption P11 C05 test ID is forbidden in shared:$listener_owner: $obsolete_id"

comment_only=$(copy_case comment-only)
case_id=h2_local_close_resets_only_the_unread_stream_and_preserves_sibling
owner=crates/http-access-runtime/src/http_serving.rs
sed -i "s/    fn ${case_id}() {}/    \/\/ fn ${case_id}() {}/" \
    "$comment_only/shared/$owner"
expect_failure "$comment_only/shared" "$comment_only/product" \
    'comment-only required H2 test name' \
    "missing P11 C05 test case in shared:$owner: $case_id"

unannotated=$(copy_case unannotated)
case_id=ordinary_forwarding_preserves_response_trailers_end_to_end
sed -i "/#\[test\]/{N;s/#\[test\]\n    fn ${case_id}()/fn ${case_id}()/;}" \
    "$unannotated/product/$product_response"
expect_failure "$unannotated/shared" "$unannotated/product" \
    'unannotated helper with a required topology name' \
    "missing P11 C05 test case in product:$product_response: $case_id"

wrong_owner=$(copy_case wrong-owner)
case_id=original_destination_is_resolved_once_before_tokio_conversion
sed -i "/fn ${case_id}()/d" "$wrong_owner/shared/$listener_owner"
other_owner=crates/http-access-runtime/src/connection_transport.rs
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" \
    "$wrong_owner/shared/$other_owner"
expect_failure "$wrong_owner/shared" "$wrong_owner/product" \
    'shared test moved to the wrong owner' \
    "wrong owner for P11 C05 test case: $case_id (expected shared:$listener_owner, found shared:$other_owner)"

wrong_root=$(copy_case wrong-root)
case_id=proxy_listener_cannot_reach_itself
sed -i "/fn ${case_id}()/d" "$wrong_root/product/$product_lifecycle"
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" \
    "$wrong_root/shared/$listener_owner"
expect_failure "$wrong_root/shared" "$wrong_root/product" \
    'product topology test replaced by a shared unit test' \
    "wrong owner for P11 C05 test case: $case_id (expected product:$product_lifecycle, found shared:$listener_owner)"

duplicate_owner=$(copy_case duplicate-owner)
case_id=connect_mitm_outer_tunnel_omits_global_origin_credentials
product_private=src/proxy/private_fields.rs
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" \
    "$duplicate_owner/product/$product_private"
expect_failure "$duplicate_owner/shared" "$duplicate_owner/product" \
    'duplicate product topology owner' \
    "duplicate owner for P11 C05 test case: $case_id (expected only product:$product_connect, also found product:$product_private)"

duplicate_definition=$(copy_case duplicate-definition)
case_id=h2_stream_task_panic_is_reported_by_the_owner
owner=crates/http-access-runtime/src/h2_stream_cancellation.rs
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" \
    "$duplicate_definition/shared/$owner"
expect_failure "$duplicate_definition/shared" "$duplicate_definition/product" \
    'duplicate exact function definition' \
    "P11 C05 test case must have one exact function definition in shared:$owner: $case_id (found 2)"

unlisted_duplicate=$(copy_case unlisted-duplicate)
case_id=h2_stream_task_panic_is_reported_by_the_owner
unlisted_owner=crates/http-access-runtime/src/unlisted_duplicate.rs
mkdir -p "$(dirname -- "$unlisted_duplicate/shared/$unlisted_owner")"
printf '#[test]\nfn %s() {}\n' "$case_id" >"$unlisted_duplicate/shared/$unlisted_owner"
expect_failure "$unlisted_duplicate/shared" "$unlisted_duplicate/product" \
    'duplicate required ID in an unlisted Rust file' \
    "duplicate owner for P11 C05 test case: $case_id"

cfg_disabled=$(copy_case cfg-disabled)
case_id=forced_h2_task_set_drop_aborts_coordinator_and_children
sed -i "/::${case_id}: test$/d" "$cfg_disabled/shared/built-tests"
expect_failure "$cfg_disabled/shared" "$cfg_disabled/product" \
    'required test excluded from the built feature set' \
    "P11 C05 test case is not built in the release feature-set inventory: shared:crates/http-access-runtime/src/h2_stream_cancellation.rs:$case_id"

shared_only_cfg_disabled=$(copy_case shared-only-cfg-disabled)
sed -i "/::${case_id}: test$/d" "$shared_only_cfg_disabled/shared/built-tests"
expect_shared_failure "$shared_only_cfg_disabled/shared" \
    'shared-only required test excluded from the built feature set' \
    "P11 C05 test case is not built in the release feature-set inventory: shared:crates/http-access-runtime/src/h2_stream_cancellation.rs:$case_id"

if C05_TEST_INVENTORY_SHARED_ROOT=$SHARED \
    C05_TEST_INVENTORY_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
    "$SHARED/scripts/check-c05-test-inventory.sh" >"$TEST_ROOT/no-product.log" 2>&1
then
    printf 'missing explicit product root was accepted\n' >&2
    exit 1
fi
grep -Fq 'P11 C05 product root is required' "$TEST_ROOT/no-product.log"

printf 'P11 C05 test inventory mutation tests passed (13 mutations plus explicit product-root enforcement)\n'
