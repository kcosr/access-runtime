#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/platform-public-api-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

packages=(
    access-async-contracts
    access-execution-context
    access-flow
    access-flow-conformance
    access-flow-relay
    access-flow-tls
    access-flow-unix
    access-identity
    access-processor-conformance
    access-processor-protocol
    access-processor-sdk
    access-rpc-framing
    access-rpc-session
    access-tls-trust
    credential-core
    http-access-conformance
    http-access-mitm
    http-access-policy-acl
    http-access-redaction
    http-access-runtime
    http-access-types
    http-access-url
)

baseline="$TEST_ROOT/baseline"
mkdir -p "$baseline/scripts/lib" "$baseline/crates"
cp "$SOURCE_ROOT/scripts/check-platform-public-api.sh" "$baseline/scripts/"
cp "$SOURCE_ROOT/scripts/lib/external-cargo-target.sh" "$baseline/scripts/lib/"
cp "$SOURCE_ROOT/platform-public-api.txt" "$baseline/"
cp "$SOURCE_ROOT/public-api.txt" "$baseline/"
for package in "${packages[@]}"; do
    mkdir -p "$baseline/crates/$package"
    cp -R "$SOURCE_ROOT/crates/$package/src" "$baseline/crates/$package/"
done

runner() {
    PIPELINE_OWNERSHIP_CHECK_MANIFEST="$SOURCE_ROOT/Cargo.toml" \
        "$1/scripts/check-platform-public-api.sh"
}

expect_failure() {
    local root=$1 description=$2 expected=$3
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

expect_success() {
    local root=$1 description=$2
    if ! runner "$root" >"$TEST_ROOT/success.log" 2>&1; then
        printf '%s was rejected\n' "$description" >&2
        cat "$TEST_ROOT/success.log" >&2
        exit 1
    fi
    grep -Fq \
        'platform policy passed (50 conservative source rows; Linux x86_64 semantic baseline passed via public-api.txt; 3 semantic targets incomplete-unrun)' \
        "$TEST_ROOT/success.log"
}

portable_sed() {
    local expression=$1 file=$2
    local temporary="$file.tmp"
    sed "$expression" "$file" >"$temporary"
    mv "$temporary" "$file"
}

runner "$baseline" >"$TEST_ROOT/pass.log"
grep -Fq 'platform policy passed (50 conservative source rows' "$TEST_ROOT/pass.log"

cat >"$TEST_ROOT/valid-platform-fixtures.rs" <<'EOF'
#![allow(dead_code, unused_macros)]

trait PlatformMethod { fn platform_method(); }
struct PlatformMethodOwner;
impl PlatformMethod for PlatformMethodOwner {
    #[cfg(windows)]
    fn platform_method() {}
    #[cfg(not(windows))]
    fn platform_method() {}
}

pub trait GenericOwner { type PlatformValue<#[cfg(windows)] T>; }
trait MacroConst { const VALUE: u8; }
struct MacroConstOwner;
impl MacroConst for MacroConstOwner {
    const VALUE: u8 = include!("included_value.rs");
}
pub const INCLUDED_PLATFORM_VALUE: u8 = include!("included_value.rs");

macro_rules! impl_items { () => { pub fn platform_macro_method() {} }; }
struct ImplMacroOwner;
impl ImplMacroOwner { #[cfg(windows)] impl_items!(); }

macro_rules! trait_items { () => { fn platform_macro_method(); }; }
pub trait TraitMacroSurface { #[cfg(windows)] trait_items!(); }

macro_rules! foreign_items { () => { pub fn platform_macro_foreign(); }; }
unsafe extern "C" { #[cfg(windows)] foreign_items!(); }
EOF
printf '%s\n' '1' >"$TEST_ROOT/included_value.rs"
rustc --edition 2024 --crate-type lib "$TEST_ROOT/valid-platform-fixtures.rs" \
    -o "$TEST_ROOT/valid-platform-fixtures.rlib"
rustc --edition 2024 --crate-type lib --cfg windows \
    -Aexplicit_builtin_cfgs_in_flags "$TEST_ROOT/valid-platform-fixtures.rs" \
    -o "$TEST_ROOT/valid-platform-fixtures-windows.rlib"

status_claim="$TEST_ROOT/status-claim"
cp -R "$baseline" "$status_claim"
portable_sed \
    's/semantic\taarch64-apple-darwin\tincomplete-unrun\t-/semantic\taarch64-apple-darwin\tpassed\tpublic-api.txt/' \
    "$status_claim/platform-public-api.txt"
expect_failure "$status_claim" 'unsupported semantic pass claim' \
    $'semantic\taarch64-apple-darwin\tincomplete-unrun\t-'

unreviewed="$TEST_ROOT/unreviewed-windows"
cp -R "$baseline" "$unreviewed"
cat >>"$unreviewed/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(windows)]
pub fn unreviewed_windows_surface() {}
EOF
expect_failure "$unreviewed" 'unreviewed Windows public syntax' \
    $'surface\tx86_64-pc-windows-msvc\twindows\tcrates/http-access-mitm/src/lib.rs\tfn\tunreviewed_windows_surface'

removed="$TEST_ROOT/removed-unix"
cp -R "$baseline" "$removed"
portable_sed '/#\[cfg(unix)\]/,/pub fn refers_to_same_directory_as/{/#\[cfg(unix)\]/d;}' \
    "$removed/crates/http-access-mitm/src/storage.rs"
expect_failure "$removed" 'removed Unix source gate' 'missing from source:'

signature="$TEST_ROOT/signature-change"
cp -R "$baseline" "$signature"
portable_sed 's/directory: &File/directory: \&mut File/' \
    "$signature/crates/http-access-mitm/src/storage.rs"
expect_failure "$signature" 'changed platform method signature' 'unreviewed in source:'

atomic="$TEST_ROOT/target-has-atomic"
cp -R "$baseline" "$atomic"
cat >>"$atomic/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(target_has_atomic = "64")]
pub fn atomic_surface() {}
EOF
expect_failure "$atomic" 'unreviewed target_has_atomic syntax' 'target_has_atomic="64"'

private_item="$TEST_ROOT/private-item"
cp -R "$baseline" "$private_item"
cat >>"$private_item/crates/http-access-mitm/src/lib.rs" <<'EOF'

mod conservative_private_surface;
EOF
cat >"$private_item/crates/http-access-mitm/src/conservative_private_surface.rs" <<'EOF'
#[cfg(windows)]
pub fn private_module_public_syntax() {}
EOF
expect_failure "$private_item" 'private-module public syntax' \
    'private_module_public_syntax'

private_trait_impl="$TEST_ROOT/private-trait-impl"
cp -R "$baseline" "$private_trait_impl"
cat >>"$private_trait_impl/crates/http-access-mitm/src/lib.rs" <<'EOF'

trait ConservativePrivateTrait {}
struct ConservativePrivateType;
#[cfg(windows)]
impl ConservativePrivateTrait for ConservativePrivateType {}
EOF
expect_failure "$private_trait_impl" 'private target-gated trait implementation' \
    'ConservativePrivateTrait for ConservativePrivateType'

test_only="$TEST_ROOT/test-only"
cp -R "$baseline" "$test_only"
cat >>"$test_only/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(all(test, windows))]
pub fn test_only_windows_syntax() {}

#[cfg_attr(test, cfg(windows))]
pub fn test_only_cfg_attr_syntax() {}
EOF
expect_success "$test_only" 'proven test-only syntax'

test_or_windows="$TEST_ROOT/test-or-windows"
cp -R "$baseline" "$test_or_windows"
cat >>"$test_or_windows/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(any(test, windows))]
pub fn production_windows_syntax() {}
EOF
expect_failure "$test_or_windows" 'cfg(any(test, windows)) production syntax' \
    'any(test,windows)'

cfg_attr_attribute="$TEST_ROOT/cfg-attr-attribute"
cp -R "$baseline" "$cfg_attr_attribute"
cat >>"$cfg_attr_attribute/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg_attr(windows, deprecated)]
pub fn platform_conditioned_attribute() {}
EOF
expect_failure "$cfg_attr_attribute" 'platform-conditioned cfg_attr attribute' \
    'cfg_attr(windows,deprecated)'

nested_cfg_attr="$TEST_ROOT/nested-cfg-attr"
cp -R "$baseline" "$nested_cfg_attr"
cat >>"$nested_cfg_attr/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg_attr(feature = "outer", cfg_attr(feature = "inner", cfg(windows)))]
pub fn nested_cfg_attr_surface() {}
EOF
expect_failure "$nested_cfg_attr" 'nested platform cfg_attr syntax' \
    'cfg_attr(feature="outer",cfg_attr(feature="inner",cfg(windows)))'

unknown_cfg_atom="$TEST_ROOT/unknown-cfg-atom"
cp -R "$baseline" "$unknown_cfg_atom"
cat >>"$unknown_cfg_atom/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(all(windows, not(debug_assertions)))]
pub fn release_windows_surface() {}
EOF
expect_failure "$unknown_cfg_atom" 'unknown cfg atom satisfiability' \
    $'surface\tx86_64-pc-windows-msvc\tall(windows,not(debug_assertions))'

cfg_attr_targets="$TEST_ROOT/cfg-attr-targets"
cp -R "$baseline" "$cfg_attr_targets"
cat >>"$cfg_attr_targets/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg_attr(windows, deprecated)]
pub fn windows_attribute_surface() {}
EOF
expect_failure "$cfg_attr_targets" 'cfg_attr exact affected targets' \
    $'surface\tx86_64-pc-windows-msvc\tcfg_attr(windows,deprecated)'

nested_cfg_attr_targets="$TEST_ROOT/nested-cfg-attr-targets"
cp -R "$baseline" "$nested_cfg_attr_targets"
cat >>"$nested_cfg_attr_targets/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg_attr(feature = "portable", cfg(windows))]
pub fn nested_windows_attribute_surface() {}
EOF
expect_failure "$nested_cfg_attr_targets" 'nested cfg_attr exact affected targets' \
    $'surface\tx86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu,aarch64-apple-darwin,x86_64-pc-windows-msvc\tcfg_attr(feature="portable",cfg(windows))'

cfg_attr_removal="$TEST_ROOT/cfg-attr-removal"
cp -R "$baseline" "$cfg_attr_removal"
cat >>"$cfg_attr_removal/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg_attr(windows, cfg(unix))]
pub fn windows_removed_surface() {}
EOF
expect_failure "$cfg_attr_removal" 'cfg_attr removal affected targets' \
    $'surface\tx86_64-pc-windows-msvc\tcfg_attr(windows,cfg(unix))'

correlated_cfg="$TEST_ROOT/correlated-cfg"
cp -R "$baseline" "$correlated_cfg"
cat >>"$correlated_cfg/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(all(windows, feature = "same", not(feature = "same")))]
pub fn contradictory_windows_surface() {}
EOF
expect_failure "$correlated_cfg" 'correlated unsatisfiable cfg expression' \
    $'surface\tnone-supported\tall(windows,feature="same",not(feature="same"))'

nested_signature="$TEST_ROOT/nested-signature"
cp -R "$baseline" "$nested_signature"
cat >>"$nested_signature/crates/http-access-mitm/src/lib.rs" <<'EOF'

pub fn nested_signature_surface(#[cfg(windows)] _windows_only: u32) {}

pub struct NestedGenericSurface<#[cfg(windows)] T> {
    #[cfg(windows)]
    pub value: T,
}
EOF
expect_failure "$nested_signature" 'nested signature and generic syntax' \
    'nested_signature_surface'

enum_field="$TEST_ROOT/enum-field"
cp -R "$baseline" "$enum_field"
cat >>"$enum_field/crates/http-access-mitm/src/lib.rs" <<'EOF'

pub enum PlatformEnumField {
    Value {
        #[cfg(windows)]
        windows_only: u32,
    },
}
EOF
expect_failure "$enum_field" 'target-gated enum variant field' \
    'PlatformEnumField::Value::windows_only'

trait_bindings="$TEST_ROOT/trait-bindings"
cp -R "$baseline" "$trait_bindings"
cat >>"$trait_bindings/crates/http-access-mitm/src/lib.rs" <<'EOF'

trait PlatformBindings {
    type Value;
    const VALUE: u32;
}
struct PlatformBindingOwner;
impl PlatformBindings for PlatformBindingOwner {
    #[cfg(windows)]
    type Value = u32;
    #[cfg(not(windows))]
    type Value = u64;
    #[cfg(windows)]
    const VALUE: u32 = 1;
    #[cfg(not(windows))]
    const VALUE: u32 = 2;
}
EOF
expect_failure "$trait_bindings" 'target-gated private trait bindings' \
    'PlatformBindingOwner::Value'
grep -Fq 'PlatformBindingOwner::VALUE' "$TEST_ROOT/failure.log"

trait_method="$TEST_ROOT/trait-method"
cp -R "$baseline" "$trait_method"
cat >>"$trait_method/crates/http-access-mitm/src/lib.rs" <<'EOF'

trait PlatformMethod {
    fn platform_method();
}
struct PlatformMethodOwner;
impl PlatformMethod for PlatformMethodOwner {
    #[cfg(windows)]
    fn platform_method() {}
    #[cfg(not(windows))]
    fn platform_method() {}
}
EOF
expect_failure "$trait_method" 'target-gated private trait implementation method' \
    'PlatformMethodOwner::platform_method'

associated_type_generics="$TEST_ROOT/associated-type-generics"
cp -R "$baseline" "$associated_type_generics"
cat >>"$associated_type_generics/crates/http-access-mitm/src/lib.rs" <<'EOF'

pub trait GenericOwner {
    type PlatformValue<#[cfg(windows)] T>;
}
EOF
expect_failure "$associated_type_generics" 'target-gated associated type generic' \
    'GenericOwner::PlatformValue'

associated_const_macro="$TEST_ROOT/associated-const-macro"
cp -R "$baseline" "$associated_const_macro"
cat >>"$associated_const_macro/crates/http-access-mitm/src/lib.rs" <<'EOF'

trait MacroConst {
    const VALUE: u8;
}
struct MacroConstOwner;
impl MacroConst for MacroConstOwner {
    const VALUE: u8 = include!("included_value.rs");
}
EOF
printf '%s\n' '1' \
    >"$associated_const_macro/crates/http-access-mitm/src/included_value.rs"
expect_failure "$associated_const_macro" 'associated const include macro' \
    'include! source is outside the conservative platform inventory'

public_const_include="$TEST_ROOT/public-const-include"
cp -R "$baseline" "$public_const_include"
cat >>"$public_const_include/crates/http-access-mitm/src/lib.rs" <<'EOF'

pub const INCLUDED_PLATFORM_VALUE: u8 = include!("included_value.rs");
EOF
printf '%s\n' '1' \
    >"$public_const_include/crates/http-access-mitm/src/included_value.rs"
expect_failure "$public_const_include" 'public const nested include macro' \
    'include! source is outside the conservative platform inventory'

foreign_api="$TEST_ROOT/foreign-api"
cp -R "$baseline" "$foreign_api"
cat >>"$foreign_api/crates/http-access-mitm/src/lib.rs" <<'EOF'

unsafe extern "C" {
    #[cfg(windows)]
    pub fn platform_foreign(value: u32) -> u32;
}
EOF
expect_failure "$foreign_api" 'target-gated public foreign function' 'platform_foreign'

extern_crate="$TEST_ROOT/extern-crate"
cp -R "$baseline" "$extern_crate"
cat >>"$extern_crate/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(windows)]
pub extern crate core as platform_core;
EOF
expect_failure "$extern_crate" 'target-gated public extern crate' 'platform_core'

named_reexport="$TEST_ROOT/named-reexport"
cp -R "$baseline" "$named_reexport"
cat >>"$named_reexport/crates/http-access-mitm/src/lib.rs" <<'EOF'

pub struct ReexportSource;
#[cfg(windows)]
pub use self::ReexportSource as WindowsReexport;
EOF
expect_failure "$named_reexport" 'target-gated named public reexport' 'WindowsReexport'

glob_reexport="$TEST_ROOT/glob-reexport"
cp -R "$baseline" "$glob_reexport"
cat >>"$glob_reexport/crates/http-access-mitm/src/lib.rs" <<'EOF'

mod glob_source { pub struct GlobType; }
pub use glob_source::*;
EOF
expect_failure "$glob_reexport" 'public glob reexport' \
    'public glob reexport is not conservatively inventoried'

macro_target="$TEST_ROOT/macro-target"
cp -R "$baseline" "$macro_target"
cat >>"$macro_target/crates/http-access-mitm/src/lib.rs" <<'EOF'

macro_rules! define_platform_surface {
    () => {
        #[cfg(windows)]
        pub fn macro_windows_only() {}
    };
}
define_platform_surface!();
EOF
expect_failure "$macro_target" 'target-gated macro definition' \
    'platform-conditioned macro form is not conservatively inventoried'

macro_metavariable="$TEST_ROOT/macro-metavariable"
cp -R "$baseline" "$macro_metavariable"
cat >>"$macro_metavariable/crates/http-access-mitm/src/lib.rs" <<'EOF'

macro_rules! define_metavariable_surface {
    ($platform:meta) => {
        #[cfg($platform)]
        pub fn metavariable_surface() {}
    };
}
define_metavariable_surface!(windows);
EOF
expect_failure "$macro_metavariable" 'macro cfg metavariable escape' \
    'platform-conditioned macro form is not conservatively inventoried'

inner_attribute="$TEST_ROOT/inner-attribute"
cp -R "$baseline" "$inner_attribute"
{
    printf '%s\n' '#![cfg(windows)]'
    cat "$inner_attribute/crates/http-access-mitm/src/lib.rs"
} >"$inner_attribute/crates/http-access-mitm/src/lib.rs.tmp"
mv "$inner_attribute/crates/http-access-mitm/src/lib.rs.tmp" \
    "$inner_attribute/crates/http-access-mitm/src/lib.rs"
expect_failure "$inner_attribute" 'file inner platform attribute' \
    $'surface\tx86_64-pc-windows-msvc\twindows'

included_source="$TEST_ROOT/included-source"
cp -R "$baseline" "$included_source"
cat >>"$included_source/crates/http-access-mitm/src/lib.rs" <<'EOF'

include!("platform_include.rs");
EOF
printf '%s\n' 'pub fn included_surface() {}' \
    >"$included_source/crates/http-access-mitm/src/platform_include.rs"
expect_failure "$included_source" 'included unaudited source' \
    'include! source is outside the conservative platform inventory'

impl_macro="$TEST_ROOT/impl-macro"
cp -R "$baseline" "$impl_macro"
cat >>"$impl_macro/crates/http-access-mitm/src/lib.rs" <<'EOF'

macro_rules! associated_items {
    () => { pub fn platform_macro_method() {} };
}
struct ImplMacroOwner;
impl ImplMacroOwner {
    #[cfg(windows)]
    associated_items!();
}
EOF
expect_failure "$impl_macro" 'target-gated impl macro invocation' \
    'platform-conditioned macro form is not conservatively inventoried'

trait_macro="$TEST_ROOT/trait-macro"
cp -R "$baseline" "$trait_macro"
cat >>"$trait_macro/crates/http-access-mitm/src/lib.rs" <<'EOF'

macro_rules! associated_items {
    () => { fn platform_macro_method(); };
}
pub trait TraitMacroSurface {
    #[cfg(windows)]
    associated_items!();
}
EOF
expect_failure "$trait_macro" 'target-gated trait macro invocation' \
    'platform-conditioned macro form is not conservatively inventoried'

foreign_macro="$TEST_ROOT/foreign-macro"
cp -R "$baseline" "$foreign_macro"
cat >>"$foreign_macro/crates/http-access-mitm/src/lib.rs" <<'EOF'

macro_rules! foreign_items {
    () => { pub fn platform_macro_foreign(); };
}
unsafe extern "C" {
    #[cfg(windows)]
    foreign_items!();
}
EOF
expect_failure "$foreign_macro" 'target-gated foreign macro invocation' \
    'platform-conditioned macro form is not conservatively inventoried'

path_override="$TEST_ROOT/path-override"
cp -R "$baseline" "$path_override"
cat >>"$path_override/crates/http-access-mitm/src/lib.rs" <<'EOF'

#[cfg(windows)]
#[path = "platform_override.rs"]
pub mod platform_override;
EOF
printf '%s\n' 'pub fn overridden_surface() {}' \
    >"$path_override/crates/http-access-mitm/src/platform_override.rs"
expect_failure "$path_override" 'platform-conditioned module path override' \
    'platform-conditioned module path override is not conservatively inventoried'

non_path_plain="$TEST_ROOT/non-path-plain"
cp -R "$baseline" "$non_path_plain"
cat >>"$non_path_plain/crates/http-access-mitm/src/lib.rs" <<'EOF'

trait PlainTupleTrait {}
struct PlainTupleLeft;
struct PlainTupleRight;
impl PlainTupleTrait for (PlainTupleLeft, PlainTupleRight) {}
EOF
expect_success "$non_path_plain" 'non-platform non-path implementation'

non_path_platform="$TEST_ROOT/non-path-platform"
cp -R "$baseline" "$non_path_platform"
cat >>"$non_path_platform/crates/http-access-mitm/src/lib.rs" <<'EOF'

trait PlatformTupleTrait {}
struct PlatformTupleLeft;
struct PlatformTupleRight;
#[cfg(windows)]
impl PlatformTupleTrait for (PlatformTupleLeft, PlatformTupleRight) {}
EOF
expect_failure "$non_path_platform" 'target-gated non-path implementation' \
    'platform-conditioned non-path impl type is not conservatively inventoried'

other_library="$TEST_ROOT/other-library"
cp -R "$baseline" "$other_library"
cat >>"$other_library/crates/http-access-types/src/lib.rs" <<'EOF'

#[cfg(windows)]
pub fn other_audited_library_surface() {}
EOF
expect_failure "$other_library" 'source in another audited library' \
    'other_audited_library_surface'

missing_package="$TEST_ROOT/missing-package"
cp -R "$baseline" "$missing_package"
portable_sed '/^\[http-access-url\]$/d' "$missing_package/public-api.txt"
expect_failure "$missing_package" 'missing public API package section' \
    'must contain exactly the audited package sections; missing: http-access-url'

unexpected_package="$TEST_ROOT/unexpected-package"
cp -R "$baseline" "$unexpected_package"
printf '%s\n' '[unexpected-package]' >>"$unexpected_package/public-api.txt"
expect_failure "$unexpected_package" 'unexpected public API package section' \
    'unexpected: unexpected-package'

outside_roots="$TEST_ROOT/outside-roots"
cp -R "$baseline" "$outside_roots"
mkdir -p "$outside_roots/crates/http-access-mitm/src/bin" \
    "$outside_roots/crates/http-access-mitm/examples" \
    "$outside_roots/tools/probe/src" \
    "$outside_roots/fixtures/probe/src"
printf '%s\n' '#[cfg(windows)] pub fn binary_surface() {}' \
    >"$outside_roots/crates/http-access-mitm/src/bin/probe.rs"
printf '%s\n' '#[cfg(windows)] pub fn unreferenced_surface() {}' \
    >"$outside_roots/crates/http-access-mitm/src/unreferenced.rs"
printf '%s\n' '#[cfg(windows)] pub fn example_surface() {}' \
    >"$outside_roots/crates/http-access-mitm/examples/probe.rs"
printf '%s\n' '#[cfg(windows)] pub fn tool_surface() {}' \
    >"$outside_roots/tools/probe/src/lib.rs"
printf '%s\n' '#[cfg(windows)] pub fn fixture_surface() {}' \
    >"$outside_roots/fixtures/probe/src/lib.rs"
expect_success "$outside_roots" 'binary and source outside audited library module roots'

printf 'platform public API mutation tests passed (41 mutations)\n'
