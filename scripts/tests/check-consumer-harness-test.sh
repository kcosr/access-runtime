#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/consumer-harness-gate-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

repository="$TEST_ROOT/repository"
mkdir -p "$repository"
(cd "$SOURCE_ROOT" && tar --exclude=.git --exclude=target -cf - .) \
    | (cd "$repository" && tar -xf -)
[[ ! -e $repository/.git && ! -L $repository/.git ]]

metadata="$TEST_ROOT/metadata.json"
features="$TEST_ROOT/features.txt"
(cd "$repository" && cargo metadata --format-version 1 --locked \
    --manifest-path fixtures/consumer-harness/Cargo.toml) >"$metadata"
(cd "$repository" && cargo tree --locked \
    --manifest-path fixtures/consumer-harness/Cargo.toml \
    -p access-runtime-consumer-managed -e features) >"$features"

runner() {
    "$repository/scripts/validate-consumer-harness.py" \
        --metadata "$metadata" \
        --managed-features "$features" \
        --repository "$repository" \
        --fixture "$repository/fixtures/consumer-harness"
}

expect_failure() {
    local description=$1 expected=$2
    if runner >"$TEST_ROOT/failure.log" 2>&1; then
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

expect_gate_failure() {
    local description=$1 expected=$2
    if (cd "$repository" && scripts/check-consumer-harness.sh) \
        >"$TEST_ROOT/gate-failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    if ! grep -Fq -- "$expected" "$TEST_ROOT/gate-failure.log"; then
        printf '%s failed for the wrong reason; expected: %s\n' \
            "$description" "$expected" >&2
        cat "$TEST_ROOT/gate-failure.log" >&2
        exit 1
    fi
}

runner >"$TEST_ROOT/pass.log"
grep -Fq 'P12 consumer harness ownership and embedding readiness passed' \
    "$TEST_ROOT/pass.log"

mkdir -p "$repository/.git" "$repository/target" \
    "$repository/fixtures/consumer-harness/target" \
    "$repository/third_party/hyper/target"
excluded_stale="fixtures/consumer-"'compile'
for excluded in \
    "$repository/.git/excluded-stale-owner" \
    "$repository/target/excluded-stale-owner" \
    "$repository/fixtures/consumer-harness/target/excluded-stale-owner" \
    "$repository/third_party/hyper/target/excluded-stale-owner"; do
    printf '%s\n' "$excluded_stale" >"$excluded"
done
runner >"$TEST_ROOT/excluded-source-pass.log"
rm -rf -- "$repository/.git"
rm -f -- "$repository/target/excluded-stale-owner" \
    "$repository/fixtures/consumer-harness/target/excluded-stale-owner" \
    "$repository/third_party/hyper/target/excluded-stale-owner"

printf '%s\n' "$excluded_stale" >"$repository/scripts/target"
expect_failure 'regular source file named target' 'stale pre-P12 owner remains'
rm "$repository/scripts/target"

mkdir -p "$repository/crates/http-access-types/target"
printf '%s\n' "$excluded_stale" \
    >"$repository/crates/http-access-types/target/stale-owner"
expect_failure 'nested crate target directory' 'stale pre-P12 owner remains'
rm -rf -- "$repository/crates/http-access-types/target"

stale_alias="access-runtime-"'forwarding-''smoke'
ln -s crates "$repository/$stale_alias"
expect_failure 'stale directory symlink alias' 'stale pre-P12 owner remains'
rm "$repository/$stale_alias"

managed="$repository/fixtures/consumer-harness/managed/Cargo.toml"
cp "$managed" "$TEST_ROOT/managed.toml"
sed -i 's#../../../crates/http-access-runtime#../../../crates/http-access-types#' "$managed"
expect_failure 'alternate canonical runtime path' \
    'shared dependency path is not exact: http-access-runtime'
cp "$TEST_ROOT/managed.toml" "$managed"

printf '\n[dev-dependencies]\nserde = "=1.0.228"\n' >>"$managed"
expect_failure 'alternate direct dependency table' \
    'manifest tables must be exactly dependencies, package, test'
cp "$TEST_ROOT/managed.toml" "$managed"

sed -i 's#base64 = "=0.22.1"#base64 = { version = "=0.22.1", registry = "alternate" }#' \
    "$managed"
expect_failure 'alternate registry source' 'alternate dependency source is forbidden: base64'
cp "$TEST_ROOT/managed.toml" "$managed"

sed -i '/http-access-runtime = /s/ }/, features = ["dev-harness"] }/' "$managed"
expect_failure 'development harness feature' 'dev-harness feature is forbidden'
cp "$TEST_ROOT/managed.toml" "$managed"

sed -i 's#../../../crates/access-tls-trust#../../../crates/access-flow#' "$managed"
expect_failure 'alternate canonical TLS trust path' \
    'shared dependency path is not exact: access-tls-trust'
cp "$TEST_ROOT/managed.toml" "$managed"

sed -i 's/, features = \["conformance-fixtures"\]//' "$managed"
expect_failure 'missing TLS trust conformance feature' \
    'consumer TLS fixture preparation must use exactly the conformance-fixtures feature'
cp "$TEST_ROOT/managed.toml" "$managed"

standalone="$repository/fixtures/consumer-harness/standalone/tests/standalone_embedding.rs"
cp "$standalone" "$TEST_ROOT/standalone.rs"
sed -i 's/fn standalone_deny_precedes_dns_and_credential_resolution/fn renamed_deny_case/' \
    "$standalone"
expect_failure 'renamed deny-before-DNS case' \
    'standalone_deny_precedes_dns_and_credential_resolution'
cp "$TEST_ROOT/standalone.rs" "$standalone"

sed -i '0,/\.preflight(/s//.resolve(/' "$standalone"
expect_failure 'factory resolution before policy decision' \
    'request factory reaches forwarding work before decision: .resolve('
cp "$TEST_ROOT/standalone.rs" "$standalone"

sed -i '/stop_admission_and_wait_closed/d' "$standalone"
expect_failure 'weakened shutdown assertion' \
    'standalone non-vacuity marker is missing: stop_admission_and_wait_closed'
cp "$TEST_ROOT/standalone.rs" "$standalone"

managed_source="$repository/fixtures/consumer-harness/managed/tests/managed_embedding.rs"
cp "$managed_source" "$TEST_ROOT/managed.rs"
sed -i 's/fn managed_reused_handle_is_rejected_after_tls_before_origin_write/fn renamed_replay_case/' \
    "$managed_source"
expect_failure 'renamed replay case' \
    'managed_reused_handle_is_rejected_after_tls_before_origin_write'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/assert_eq!(audit.calls.load(Ordering::SeqCst), 1);/assert_eq!(audit.calls.load(Ordering::SeqCst), 0);/' \
    "$managed_source"
expect_failure 'weakened started-audit attempt assertion' \
    'started-audit case exact assertion is missing: audit\.calls\.load'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/assert_eq!(admission_calls.load(Ordering::SeqCst), 0);/assert_eq!(admission_calls.load(Ordering::SeqCst), 1);/' \
    "$managed_source"
expect_failure 'weakened started-audit admission assertion' \
    'started-audit case exact assertion is missing: admission_calls\.load'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/assert_eq!(redemption_calls.load(Ordering::SeqCst), 0);/assert_eq!(redemption_calls.load(Ordering::SeqCst), 1);/' \
    "$managed_source"
expect_failure 'weakened started-audit redemption assertion' \
    'started-audit case exact assertion is missing: redemption_calls\.load'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/TerminalAuditReconciliation::Committed/TerminalAuditReconciliation::AlreadyCommitted/g' \
    "$managed_source"
expect_failure 'weakened durable-audit first reconciliation' \
    'durable-audit exact reconciliation assertion is missing: TerminalAuditReconciliation::Committed'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/ledger.terminalizations.load(Ordering::SeqCst), 1/ledger.terminalizations.load(Ordering::SeqCst), 2/' \
    "$managed_source"
expect_failure 'weakened durable-audit exact-once assertion' \
    'must assert exactly one terminalization before and after replay'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/second TLS session closes before HTTP origin write/second TLS session closes/' \
    "$managed_source"
expect_failure 'weakened replay no-origin-write assertion' \
    'replay case non-vacuity marker is missing: second TLS session closes before HTTP origin write'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/assert_eq!(redeemer.calls.load(Ordering::SeqCst), 2);/assert_eq!(redeemer.calls.load(Ordering::SeqCst), 1);/' \
    "$managed_source"
expect_failure 'weakened replay redemption count' \
    'replay case exact assertion is missing: redeemer\.calls\.load'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/assert_eq!(origin_closes.load(Ordering::SeqCst), 1);/assert_eq!(origin_closes.load(Ordering::SeqCst), 2);/' \
    "$managed_source"
expect_failure 'weakened lease close-count assertion' \
    'absolute-expiry case exact assertion is missing: origin_closes\.load'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/renewals.load(Ordering::SeqCst) >= 2/renewals.load(Ordering::SeqCst) >= 1/' \
    "$managed_source"
expect_failure 'weakened lease renewal non-vacuity assertion' \
    'absolute-expiry case non-vacuity marker is missing: >= 2'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/(170\.\.=800)/(0..=u64::MAX)/' \
    "$managed_source"
expect_failure 'weakened immutable lease-cap timing assertion' \
    'absolute-expiry exact original-cap timing assertion is missing'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i 's/DecisionReasonCategory::Expired, 4/DecisionReasonCategory::Expired, 2/' \
    "$managed_source"
expect_failure 'weakened invalid-renewal reason assertion' \
    'invalid-renewal case non-vacuity marker is missing: DecisionReasonCategory::Expired, 4'
cp "$TEST_ROOT/managed.rs" "$managed_source"

sed -i '0,/DecisionReasonCategory::Expired, 3/s//DecisionReasonCategory::Expired, 2/' \
    "$managed_source"
expect_failure 'weakened revocation reason assertion' \
    'lease-revocation case non-vacuity marker is missing: DecisionReasonCategory::Expired, 3'
cp "$TEST_ROOT/managed.rs" "$managed_source"

executor="$repository/crates/http-access-runtime/src/managed_executor.rs"
cp "$executor" "$TEST_ROOT/managed_executor.rs"
sed -i '0,/\.commit_audit(/s//.__audit_marker(/' "$executor"
sed -i '0,/\.resolve_and_pin(/s//.commit_audit(/' "$executor"
sed -i '0,/\.__audit_marker(/s//.resolve_and_pin(/' "$executor"
expect_failure 'network resolution before managed started audit' \
    'managed production audit commit must precede network resolution'
cp "$TEST_ROOT/managed_executor.rs" "$executor"

sed -i 's/assert!(!lock(&proof.failure_wire).is_empty());/assert!(true);/' "$standalone"
expect_failure 'vacuous raw failure-wire corpus' \
    'post-injection failure privacy corpus is vacuous: failure_wire'
cp "$TEST_ROOT/standalone.rs" "$standalone"

sed -i 's/window != reversible_bytes/window == reversible_bytes/' "$standalone"
expect_failure 'weakened raw failure-wire secret scan' \
    'raw failure-wire secret check is missing: window != reversible_bytes'
cp "$TEST_ROOT/standalone.rs" "$standalone"

sed -i 's/lock(&proof.failure_wire).push(response.clone());/{ let mut leaked = response.clone(); leaked.extend_from_slice(SECRET); lock(\&proof.failure_wire).push(leaked); }/' \
    "$standalone"
if (cd "$repository" && cargo test --quiet --locked \
    --manifest-path fixtures/consumer-harness/Cargo.toml \
    -p access-runtime-consumer-standalone --test standalone_embedding \
    standalone_origin_failure_after_secret_injection_is_sanitized) \
    >"$TEST_ROOT/failure-wire-test.log" 2>&1; then
    printf 'injected failure-wire secret was accepted\n' >&2
    exit 1
fi
if ! grep -Fq 'failure response retained reversible secret material' \
    "$TEST_ROOT/failure-wire-test.log"; then
    printf 'injected failure-wire secret failed for the wrong reason\n' >&2
    cat "$TEST_ROOT/failure-wire-test.log" >&2
    exit 1
fi
cp "$TEST_ROOT/standalone.rs" "$standalone"

surface="$repository/fixtures/consumer-harness/surface/src/main.rs"
cp "$surface" "$TEST_ROOT/surface-main.rs"
surface_manifest="$repository/fixtures/consumer-harness/surface/Cargo.toml"
cp "$surface_manifest" "$TEST_ROOT/surface.toml"
sed -i '/^access-processor-conformance = /d' "$surface_manifest"
expect_failure 'removed processor conformance dependency' \
    'surface direct dependency set differs from the exact contract'
cp "$TEST_ROOT/surface.toml" "$surface_manifest"

sed -i '/^    compile_processor_conformance_surface();$/d' "$surface"
expect_failure 'removed processor conformance embedding invocation' \
    'processor conformance embedding must be invoked exactly once from main'
cp "$TEST_ROOT/surface-main.rs" "$surface"

sed -i '/^    verify_tls_pki_interoperability();$/d' "$surface"
expect_failure 'removed TLS fixture interoperability invocation' \
    'TLS fixture interoperability must be invoked exactly once from main'
cp "$TEST_ROOT/surface-main.rs" "$surface"

sed -i '/^fn main() {/a\    panic!("AR-F15 injected runtime panic");' "$surface"
expect_gate_failure 'runtime-panicking consumer surface' 'AR-F15 injected runtime panic'
cp "$TEST_ROOT/surface-main.rs" "$surface"

printf '%s\n' 'const PRODUCT: &str = "acl_proxy";' \
    >"$repository/fixtures/consumer-harness/managed/tests/product.rs"
expect_failure 'product import token' 'forbidden product'
rm "$repository/fixtures/consumer-harness/managed/tests/product.rs"

old_fixture="fixtures/consumer-"'compile'
printf 'stale\n' >"$repository/$old_fixture"
expect_failure 'untracked stale fixture owner' 'stale pre-P12 owner remains'
rm "$repository/$old_fixture"

old_signer="crates/http-access-mitm/tests/managed_"'signer_process.rs'
mkdir -p "$(dirname -- "$repository/$old_signer")"
printf 'stale\n' >"$repository/$old_signer"
expect_failure 'untracked relocated process proof' 'stale pre-P12 owner remains'

printf 'P12 consumer harness gate mutation tests passed (36 mutations)\n'
