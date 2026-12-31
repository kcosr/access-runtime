#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/upgrade-ownership-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT INT TERM

make_fixture() {
    local fixture=$1
    rm -rf -- "$fixture"
    mkdir -p "$fixture/scripts" "$fixture/crates/http-access-runtime/src/upgrade_relay"
    cp "$SOURCE_ROOT/scripts/check-upgrade-core-ownership.py" "$fixture/scripts/"
    cat >"$fixture/crates/http-access-runtime/src/upgrade_runtime.rs" <<'RS'
struct UpgradeAdmissionError;
impl UpgradeAdmissionError { const AllocationFailed: Self = Self; }
pub(super) fn allocate_initialized(bytes: usize) -> Result<Vec<u8>, UpgradeAdmissionError> {
    let mut allocation = Vec::new();
    allocation.try_reserve_exact(bytes).map_err(|_| UpgradeAdmissionError::AllocationFailed)?;
    if allocation.capacity() != bytes {
        return Err(UpgradeAdmissionError::AllocationFailed);
    }
    Ok(allocation)
}
pub(super) fn allocate_capacity(bytes: usize) -> Result<Vec<u8>, UpgradeAdmissionError> {
    let mut allocation = Vec::new();
    allocation.try_reserve_exact(bytes).map_err(|_| UpgradeAdmissionError::AllocationFailed)?;
    if allocation.capacity() != bytes {
        return Err(UpgradeAdmissionError::AllocationFailed);
    }
    Ok(allocation)
}
#[cfg(test)]
mod tests { fn fixture_vec_is_irrelevant() { let _ = Vec::new(); } }
RS
    cat >"$fixture/crates/http-access-runtime/src/upgrade_relay.rs" <<'RS'
mod capacity;
struct ReservationOwnedArena { storage: Vec<u8> }
impl ReservationOwnedArena { fn clear(&mut self) { self.storage.clear(); } }
RS
    cat >"$fixture/crates/http-access-runtime/src/upgrade_relay/capacity.rs" <<'RS'
#[cfg(test)]
mod helper_tests { fn fixture_only() { let _ = Vec::new(); } }
fn bounded_production_helper() { let _scratch = [0_u8; 8192]; }
RS
    cat >"$fixture/crates/http-access-runtime/src/lib.rs" <<'RS'
mod upgrade_relay;
mod upgrade_runtime;
RS
    printf '%s\n' 'pub(crate) fn execute() {}' >"$fixture/crates/http-access-runtime/src/forwarding_executor.rs"
    printf '%s\n' 'pub(crate) fn execute() {}' >"$fixture/crates/http-access-runtime/src/managed_executor.rs"
    git -C "$fixture" init -q
    git -C "$fixture" add crates/http-access-runtime/src
}

runner() {
    UPGRADE_OWNERSHIP_ROOT=$1 "$1/scripts/check-upgrade-core-ownership.py"
}

expect_failure() {
    local description=$1 expected=$2 fixture="$TEST_ROOT/case"
    if runner "$fixture" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    grep -Fq -- "$expected" "$TEST_ROOT/failure.log" || {
        printf '%s failed for the wrong reason; expected: %s\n' "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    }
}

fixture="$TEST_ROOT/case"
make_fixture "$fixture"
runner "$fixture" >/dev/null

make_fixture "$fixture"
sed -i '1i #[cfg_attr(\n    not(test),\n    expect(dead_code, reason = "C04 core is dormant until C05 atomic adoption")\n)]' \
    "$fixture/crates/http-access-runtime/src/lib.rs"
expect_failure 'restored obsolete relay dormancy expectation' \
    'obsolete C04 dormancy expectation must not guard the live C05 core'

make_fixture "$fixture"
sed -i '/mod upgrade_relay;/d' "$fixture/crates/http-access-runtime/src/lib.rs"
expect_failure 'missing live relay declaration' \
    'C05 must retain exactly one live module declaration for upgrade_relay'

make_fixture "$fixture"
printf '%s\n' 'mod upgrade_runtime;' >>"$fixture/crates/http-access-runtime/src/lib.rs"
expect_failure 'duplicate live runtime declaration' \
    'C05 must retain exactly one live module declaration for upgrade_runtime'

make_fixture "$fixture"
sed -i '1i struct CompressionOutput(Vec<u8>);\nfn output() { let _ = Vec::new(); }' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'independent compression output' 'independent relay allocation is forbidden'

make_fixture "$fixture"
sed -i '1i async fn drain<R: tokio::io::AsyncReadExt>(mut reader: R) { let mut output = Vec::new(); reader.read_to_end(&mut output).await.unwrap(); }' \
    "$fixture/crates/http-access-runtime/src/upgrade_relay.rs"
expect_failure 'unbounded relay read' 'whole-stream relay read is forbidden'

make_fixture "$fixture"
sed -i '/fn allocate_capacity/a\    let _detached = Vec::with_capacity(bytes);' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'second allocation inside arena helper' \
    'allocation helper allocate_capacity must construct exactly one owned arena buffer'

make_fixture "$fixture"
sed -i '/fn allocate_capacity/,/^}/s/try_reserve_exact/try_reserve/' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'nonexact arena allocation' 'allocation helper allocate_capacity is not exact and admission-owned'

make_fixture "$fixture"
sed -i '/if allocation.capacity() != bytes/,+2d' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'missing retained-capacity equality rejection' \
    'allocation helper allocate_capacity must reject retained capacity unequal to requested bytes'

make_fixture "$fixture"
sed -i '/fn allocate_capacity/,/^}/s/capacity() != bytes/capacity() < bytes/' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'weakened retained-capacity equality rejection' \
    'allocation helper allocate_capacity must reject retained capacity unequal to requested bytes'

make_fixture "$fixture"
sed -i '/fn allocate_capacity/,/^}/d' "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'missing arena allocation helper' \
    'missing reservation-owned allocation helper allocate_capacity'

make_fixture "$fixture"
sed -i 's/pub(super) fn allocate_initialized/pub(crate) fn allocate_initialized/' \
    "$fixture/crates/http-access-runtime/src/upgrade_runtime.rs"
expect_failure 'broadened on-demand arena helper visibility' \
    'missing reservation-owned allocation helper allocate_initialized'

make_fixture "$fixture"
printf '\nfn unaccounted_after_tests() { let _ = Vec::new(); }\n' \
    >>"$fixture/crates/http-access-runtime/src/upgrade_relay/capacity.rs"
expect_failure 'independent child allocation after test module' 'independent relay allocation is forbidden'

make_fixture "$fixture"
printf '\nasync fn unbounded_after_tests(mut reader: R, output: &mut Vec<u8>) { reader.read_to_end(output).await; }\n' \
    >>"$fixture/crates/http-access-runtime/src/upgrade_relay/capacity.rs"
expect_failure 'unbounded child read after test module' 'whole-stream relay read is forbidden'

printf 'P11 C05 live upgrade ownership mutation tests passed\n'
