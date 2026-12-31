#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/pipeline-ownership-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/baseline"
mkdir -p "$BASELINE/scripts/lib" "$BASELINE/crates/http-access-runtime/src"
cp "$SOURCE_ROOT/scripts/check-pipeline-ownership.sh" \
    "$SOURCE_ROOT/scripts/check-header-ownership.sh" \
    "$SOURCE_ROOT/scripts/check-platform-public-api.sh" \
    "$BASELINE/scripts/"
cp "$SOURCE_ROOT/scripts/lib/external-cargo-target.sh" "$BASELINE/scripts/lib/"
printf '%s\n' 'mod pipeline;' >"$BASELINE/crates/http-access-runtime/src/lib.rs"

cat >"$BASELINE/crates/http-access-runtime/src/pipeline.rs" <<'EOF'
pub struct RequestPipeline;

#[cfg(test)]
use test_only::Ignored;

fn execute(context: Context, facts: Facts, request: Request) {
    match context.decide(&facts, request) {
        Respond(response) => context.respond(response),
        Forward(exchange) => context.forward(exchange),
        Invalid(error) => context.fail_closed(error),
    }
}

#[cfg(test)]
mod tests {
    fn ignored(other: Context, facts: Facts, request: Request) {
        other.decide(&facts, request);
        other.respond(response);
        other.forward(exchange);
        other.fail_closed(error);
        struct RequestPipeline;
    }
}
EOF

FAKE_BIN="$TEST_ROOT/fake-bin"
FAKE_CACHE="$TEST_ROOT/fake-cache"
FAKE_TARGET_RECORD="$TEST_ROOT/fake-target-record"
mkdir -p "$FAKE_BIN"
cat >"$FAKE_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${CARGO_TARGET_DIR:?}" >"${FAKE_TARGET_RECORD:?}"
mkdir -p "$CARGO_TARGET_DIR"
touch "$CARGO_TARGET_DIR/checker-ran"
printf '%s\n' 'shared request pipeline ownership gate passed'
EOF
chmod +x "$FAKE_BIN/cargo"

assert_default_target_lifecycle() {
    local script=$1
    env -u CARGO_TARGET_DIR -u ACCESS_RUNTIME_BUILD_ROOT \
        PATH="$FAKE_BIN:$PATH" \
        XDG_CACHE_HOME="$FAKE_CACHE" \
        FAKE_TARGET_RECORD="$FAKE_TARGET_RECORD" \
        PIPELINE_OWNERSHIP_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
        "$BASELINE/scripts/$script" >"$TEST_ROOT/default-target.log"
    local default_target
    default_target=$(cat "$FAKE_TARGET_RECORD")
    case "$default_target" in
        "$FAKE_CACHE"/access-runtime/repository-check.*) ;;
        *)
            printf '%s used unexpected default target directory: %s\n' \
                "$script" "$default_target" >&2
            exit 1
            ;;
    esac
    if [[ -e "$default_target" ]]; then
        printf '%s did not clean default target directory: %s\n' \
            "$script" "$default_target" >&2
        exit 1
    fi
}

assert_default_target_lifecycle check-pipeline-ownership.sh
assert_default_target_lifecycle check-header-ownership.sh
assert_default_target_lifecycle check-platform-public-api.sh

CHECKER_TARGET="$TEST_ROOT/checker-target"
runner() {
    CARGO_TARGET_DIR="$CHECKER_TARGET" \
    PIPELINE_OWNERSHIP_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
        "$1/scripts/check-pipeline-ownership.sh"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'shared request pipeline ownership gate passed' "$TEST_ROOT/pass.log"

test_only="$TEST_ROOT/test-only-module"
cp -R "$BASELINE" "$test_only"
printf '%s\n' 'mod pipeline;' '#[cfg(test)]' 'mod hidden_tests;' \
    >"$test_only/crates/http-access-runtime/src/lib.rs"
printf '%s\n' 'fn ignored(context: Context, facts: Facts, request: Request) { context.decide(&facts, request); }' \
    >"$test_only/crates/http-access-runtime/src/hidden_tests.rs"
runner "$test_only" >"$TEST_ROOT/test-only-pass.log"
grep -Fq 'shared request pipeline ownership gate passed' "$TEST_ROOT/test-only-pass.log"

expect_failure() {
    local root=$1
    local description=$2
    local expected=$3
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

case_index=0
for mutation in \
    'context.decide(&facts, request);' \
    'context.respond(response);' \
    'context.forward(exchange);' \
    'context.fail_closed(error);'
do
    case_index=$((case_index + 1))
    case_root="$TEST_ROOT/case-$case_index"
    cp -R "$BASELINE" "$case_root"
    sed -i "/fn execute/a\    $mutation" \
        "$case_root/crates/http-access-runtime/src/pipeline.rs"
    expect_failure "$case_root" "duplicate pipeline operation: $mutation" \
        'exactly one'
done

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, facts: Facts, request: Request) { context.decide(&facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'second shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, request_facts: Facts, request: Request) { context.decide(&request_facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'renamed-facts shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, request_facts: &Facts, request: Request) { context.decide(request_facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'borrowed-facts shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, request_facts: Facts, request: Request) { DecisionProvider::decide(&context, &request_facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'UFCS shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, request_facts: &Facts, request: Request) { DecisionProvider::decide(&context, request_facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'borrowed-facts UFCS shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, request_facts: Facts, request: Request) { let call = DecisionProvider::decide; call(&context, &request_facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'aliased shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'macro_rules! bypass { () => { context.decide(&request_facts, request); } }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'macro shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, facts: Facts, request: Request) { external_decision_call!(context, facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'unaudited external decision macro' \
    'production macro is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'fn bypass(context: Context, facts: Facts, request: Request) { untrusted::info!(context, facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'qualified safe-basename macro' \
    'production macro is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'macro_rules! bridge { () => {} } fn bypass(context: Context, facts: Facts, request: Request) { untrusted::bridge!(context, facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'qualified local-name-collision macro' \
    'production macro is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'use untrusted::info; fn bypass(context: Context, facts: Facts, request: Request) { info!(context, facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'safe-basename macro import shadow' \
    'production macro is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'use untrusted as tracing; fn bypass(context: Context, facts: Facts, request: Request) { tracing::info!(context, facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'trusted macro namespace import shadow' \
    'production macro is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'mod tracing { pub use untrusted::info; } fn bypass(context: Context, facts: Facts, request: Request) { tracing::info!(context, facts, request); }' \
    >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'trusted macro namespace local-module shadow' \
    'production macro is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
printf '%s\n' 'mod pipeline;' 'mod hidden_tests;' \
    >"$case_root/crates/http-access-runtime/src/lib.rs"
printf '%s\n' 'fn bypass(context: Context, facts: Facts, request: Request) { context.decide(&facts, request); }' \
    >"$case_root/crates/http-access-runtime/src/hidden_tests.rs"
expect_failure "$case_root" 'production module with test-looking filename' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
printf '%s\n' 'mod pipeline;' '#[path = "hidden_tests.rs"]' 'mod harmless;' \
    >"$case_root/crates/http-access-runtime/src/lib.rs"
printf '%s\n' 'fn clean() {}' >"$case_root/crates/http-access-runtime/src/harmless.rs"
printf '%s\n' 'fn bypass(context: Context, facts: Facts, request: Request) { context.decide(&facts, request); }' \
    >"$case_root/crates/http-access-runtime/src/hidden_tests.rs"
expect_failure "$case_root" 'production module path override' \
    'production module path override is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
printf '%s\n' 'mod pipeline;' '#[cfg_attr(unix, path = "hidden_tests.rs")]' 'mod harmless;' \
    >"$case_root/crates/http-access-runtime/src/lib.rs"
printf '%s\n' 'fn clean() {}' >"$case_root/crates/http-access-runtime/src/harmless.rs"
printf '%s\n' 'fn bypass(context: Context, facts: Facts, request: Request) { context.decide(&facts, request); }' \
    >"$case_root/crates/http-access-runtime/src/hidden_tests.rs"
expect_failure "$case_root" 'production cfg_attr module path override' \
    'production module path override is not ownership-audited'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
python3 - "$case_root/crates/http-access-runtime/src/pipeline.rs" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
source = source.replace(
    "match context.decide(&facts, request) {",
    'let _spoof = "context.decide(&facts, request)"; match Respond(response) {',
    1,
)
path.write_text(source, encoding="utf-8")
PY
expect_failure "$case_root" 'string-spoofed shared decision caller' \
    'DecisionProvider::decide must have exactly one shared production caller'

case_index=$((case_index + 1))
case_root="$TEST_ROOT/case-$case_index"
cp -R "$BASELINE" "$case_root"
mkdir -p "$case_root/crates/other/src"
printf '%s\n' 'struct RequestPipeline;' >"$case_root/crates/other/src/lib.rs"
expect_failure "$case_root" 'second shared pipeline definition' \
    'RequestPipeline must have exactly one shared production definition'

printf 'shared request pipeline ownership mutation tests passed (%d mutations)\n' \
    "$case_index"
