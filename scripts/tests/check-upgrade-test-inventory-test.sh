#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/upgrade-inventory-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT INT TERM
BASELINE="$TEST_ROOT/baseline"
mkdir -p "$BASELINE/scripts"
cp "$SOURCE_ROOT/scripts/check-upgrade-test-inventory.sh" "$BASELINE/scripts/"

requirements="$TEST_ROOT/requirements.tsv"
"$BASELINE/scripts/check-upgrade-test-inventory.sh" --requirements >"$requirements"
[[ $(wc -l <"$requirements") -eq 203 ]] || {
    printf 'P11 C04 synthetic inventory must contain exactly 203 owner/case pairs\n' >&2
    exit 1
}
[[ $(cut -f1 "$requirements" | sort -u | wc -l) -eq 3 ]] || {
    printf 'P11 C04 synthetic inventory must contain exactly three owners\n' >&2
    exit 1
}

while IFS=$'\t' read -r owner case_id; do
    file="$BASELINE/$owner"
    if [[ ! -e $file ]]; then
        mkdir -p "$(dirname -- "$file")"
        printf '%s\n' '#[cfg(test)]' 'mod tests {' >"$file"
    fi
    printf '    #[tokio::test]\n    async fn %s() {}\n' "$case_id" >>"$file"
done <"$requirements"
while IFS= read -r owner; do
    printf '%s\n' '}' >>"$BASELINE/$owner"
done < <(cut -f1 "$requirements" | sort -u)

runner() {
    UPGRADE_TEST_INVENTORY_ROOT=$1 \
    UPGRADE_TEST_INVENTORY_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
        "$1/scripts/check-upgrade-test-inventory.sh"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq '203 exact owner/case pairs across runtime, relay, and capacity' "$TEST_ROOT/pass.log"

expect_failure() {
    local root=$1 description=$2 expected=$3
    if runner "$root" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    grep -Fq -- "$expected" "$TEST_ROOT/failure.log" || {
        printf '%s failed for the wrong reason; expected: %s\n' "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    }
}

runtime=crates/http-access-runtime/src/upgrade_runtime.rs
relay=crates/http-access-runtime/src/upgrade_relay.rs

missing="$TEST_ROOT/missing"
cp -R "$BASELINE" "$missing"
case_id=post_commit_uses_one_upgrade_lifetime_clock
sed -i "s/fn ${case_id}()/fn removed_${case_id}()/" "$missing/$runtime"
expect_failure "$missing" 'missing new runtime case' \
    "missing P11 C04 runtime test case in $runtime: $case_id"

wrong="$TEST_ROOT/wrong"
cp -R "$BASELINE" "$wrong"
case_id=checked_handshake_facts_are_independent_of_observation
sed -i "/fn ${case_id}()/d" "$wrong/$relay"
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" "$wrong/$runtime"
expect_failure "$wrong" 'wrong-owner relay case' \
    "missing P11 C04 relay test case in $relay: $case_id"

ignored="$TEST_ROOT/ignored"
cp -R "$BASELINE" "$ignored"
case_id=upgrade_idle_is_shared_across_both_relay_directions
sed -i "/fn ${case_id}()/i\\    #[ignore]" "$ignored/$relay"
expect_failure "$ignored" 'ignored relay case' \
    "missing P11 C04 relay test case in $relay: $case_id"

duplicate="$TEST_ROOT/duplicate"
cp -R "$BASELINE" "$duplicate"
case_id=constructor_binds_baseline_relay_capacity
sed -i "/^}$/i\\    #[test]\\n    fn ${case_id}() {}" "$duplicate/$runtime"
expect_failure "$duplicate" 'duplicate runtime case' \
    "test case must have one exact function definition in $runtime: $case_id (found 2)"

extra="$TEST_ROOT/extra"
cp -R "$BASELINE" "$extra"
sed -i '/^}$/i\    #[test]\n    fn untracked_upgrade_behavior() {}' "$extra/$relay"
expect_failure "$extra" 'untracked relay case' \
    "unexpected P11 C04 relay test case in $relay: untracked_upgrade_behavior"

capacity=crates/http-access-runtime/src/upgrade_relay/capacity.rs
missing_capacity="$TEST_ROOT/missing-capacity"
cp -R "$BASELINE" "$missing_capacity"
case_id=stalled_fragment_boundary_services_peer_close_and_acknowledges_it
sed -i "s/fn ${case_id}()/fn removed_${case_id}()/" "$missing_capacity/$capacity"
expect_failure "$missing_capacity" 'missing child-module close-liveness case' \
    "missing P11 C04 capacity test case in $capacity: $case_id"

printf 'P11 C04 upgrade test inventory mutation tests passed\n'
