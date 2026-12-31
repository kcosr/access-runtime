#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/private-activation-api-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

toolchain='nightly-2026-07-13'
flow_crate="$TEST_ROOT/access-flow-tls"
trust_crate="$TEST_ROOT/access-tls-trust"
generated="$TEST_ROOT/generated.txt"
baseline="$TEST_ROOT/baseline.txt"
flow_rustdoc="$TEST_ROOT/target/x86_64-unknown-linux-gnu/doc/access_flow_tls.json"
trust_rustdoc="$TEST_ROOT/target/x86_64-unknown-linux-gnu/doc/access_tls_trust.json"
mkdir -p "$flow_crate/src" "$trust_crate/src"
cat >"$flow_crate/Cargo.toml" <<'EOF'
[package]
name = "access-flow-tls"
version = "0.1.0"
edition = "2024"

[dependencies]
rustls-webpki = { version = "=0.103.16", default-features = false, features = ["alloc", "ring", "std"] }
x509-cert = { version = "=0.3.0", default-features = false }
EOF
cat >"$trust_crate/Cargo.toml" <<'EOF'
[package]
name = "access-tls-trust"
version = "0.1.0"
edition = "2024"

[dependencies]
rustls = { version = "=0.23.46", default-features = false, features = ["ring", "std", "tls12"] }
EOF

write_safe_flow() {
    printf 'pub struct SafePublicContract;\n' >"$flow_crate/src/lib.rs"
    rm -f -- "$flow_crate/src/adapter.rs"
}

write_safe_trust() {
    cat >"$trust_crate/src/lib.rs" <<'EOF'
use rustls::client::WantsClientCert;
use rustls::{ClientConfig, ConfigBuilder, WantsVerifier};

pub struct PreparedTlsClientTrust;
pub enum TlsTrustLoadError {
    Internal,
}

impl PreparedTlsClientTrust {
    pub fn install_into_rustls_builder(
        &self,
        builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    ) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, TlsTrustLoadError> {
        Ok(builder.dangerous().with_custom_certificate_verifier(todo!()))
    }
}
EOF
}

generate_rustdoc() {
    local crate=$1
    env -u RUSTDOCFLAGS \
        CARGO_TARGET_DIR="$TEST_ROOT/target" \
        CARGO_NET_OFFLINE=true \
        RUSTUP_TOOLCHAIN="$toolchain" \
        cargo rustdoc --manifest-path "$crate/Cargo.toml" \
        --target x86_64-unknown-linux-gnu -- \
        -Z unstable-options --output-format json --document-hidden-items \
        >>"$TEST_ROOT/rustdoc.log" 2>&1 || {
            cat "$TEST_ROOT/rustdoc.log" >&2
            exit 1
        }
}

generate() {
    : >"$generated"
    for package in access-flow-tls access-tls-trust; do
        local crate="$TEST_ROOT/$package"
        if [[ -s "$generated" ]]; then
            printf '\n' >>"$generated"
        fi
        printf '[%s]\n' "$package" >>"$generated"
        CARGO_TARGET_DIR="$TEST_ROOT/target" \
            CARGO_NET_OFFLINE=true \
            RUSTUP_TOOLCHAIN="$toolchain" \
            cargo public-api --manifest-path "$crate/Cargo.toml" \
            --color never 2>"$TEST_ROOT/generation.log" >>"$generated" || {
                cat "$TEST_ROOT/generation.log" >&2
                exit 1
            }
    done
    : >"$TEST_ROOT/rustdoc.log"
    generate_rustdoc "$flow_crate"
    generate_rustdoc "$trust_crate"
}

check_api() {
    "$SOURCE_ROOT/scripts/check-private-activation-public-api.py" \
        "$generated" "$baseline" "$flow_rustdoc" "$trust_rustdoc"
}

expect_failure() {
    local description=$1
    local expected=$2
    generate
    if check_api >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        cat "$generated" >&2
        exit 1
    fi
    if ! grep -Fq "$expected" "$TEST_ROOT/failure.log"; then
        printf '%s failed for the wrong reason; expected: %s\n' \
            "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    fi
}

write_safe_flow
write_safe_trust
generate
cp "$generated" "$baseline"
check_api >"$TEST_ROOT/pass.log"

cat >"$flow_crate/src/lib.rs" <<'EOF'
pub struct SafePublicContract;
const HIDDEN_TEXT: &str = r#"#[doc(hidden)]"#;
// #[doc(hidden)]
/* #[doc(hidden)] */
EOF
generate
check_api >"$TEST_ROOT/non-code-pass.log"

cat >"$flow_crate/src/lib.rs" <<'EOF'
mod adapter;
pub use adapter::leaked_certificate;
EOF
cat >"$flow_crate/src/adapter.rs" <<'EOF'
use x509_cert::Certificate;

pub fn leaked_certificate(_: Certificate) {}
EOF
expect_failure \
    'short imported Certificate in adapter public signature' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/lib.rs" <<'EOF'
mod adapter;
pub use adapter::leaked_certificate;
EOF
cat >"$flow_crate/src/adapter.rs" <<'EOF'
pub fn leaked_certificate(
    _: x509_cert::Certificate,
    _: webpki::EndEntityCert<'_>,
) {
}
EOF
expect_failure \
    'multiline fully qualified certificate public signature' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/lib.rs" <<'EOF'
pub use webpki::EndEntityCert;
pub use x509_cert::Certificate;
EOF
expect_failure 'direct lib reexports of private activation types' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/lib.rs" <<'EOF'
pub use webpki::EndEntityCert as PublicEndEntity;
pub use x509_cert::Certificate as PublicCertificate;
EOF
expect_failure 'renamed lib reexports of private activation types' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/lib.rs" <<'EOF'
mod adapter;
pub use adapter::hidden_certificate;
EOF
cat >"$flow_crate/src/adapter.rs" <<'EOF'
use x509_cert::Certificate;

#[doc(hidden)]
pub fn hidden_certificate(_: Certificate) {}
EOF
expect_failure 'doc-hidden imported Certificate adapter function with local reexport' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/adapter.rs" <<'EOF'
use x509_cert::Certificate;

#[doc(hidden, alias = "foo")]
pub fn hidden_certificate(_: Certificate) {}
EOF
expect_failure 'doc-hidden with additional metadata on imported Certificate adapter function' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/adapter.rs" <<'EOF'
use x509_cert::Certificate;

#[cfg_attr(not(any()), doc(hidden))]
pub fn hidden_certificate(_: Certificate) {}
EOF
expect_failure 'cfg_attr-nested doc-hidden imported Certificate adapter function' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

cat >"$flow_crate/src/adapter.rs" <<'EOF'
use x509_cert::Certificate;

macro_rules! emit_with_attribute {
    ($attribute:meta, $item:item) => {
        #[$attribute]
        $item
    };
}

emit_with_attribute!(
    doc(hidden),
    pub fn hidden_certificate<T: Into<Certificate>>(_: T) {}
);
EOF
expect_failure 'macro-expanded doc-hidden generic imported Certificate function' \
    'access-flow-tls rustdoc JSON references a private certificate activation type'

write_safe_flow
cat >>"$trust_crate/src/lib.rs" <<'EOF'

#[doc(hidden)]
pub fn hidden_roots() -> rustls::RootCertStore {
    rustls::RootCertStore::empty()
}
EOF
expect_failure 'doc-hidden trust-root export' \
    'access-tls-trust rustdoc JSON exposes a raw root or verifier type'

write_safe_trust
cat >>"$trust_crate/src/lib.rs" <<'EOF'

pub fn leaked_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::ring::default_provider().into()
}
EOF
expect_failure 'additional Rustls activation surface' \
    'access-tls-trust must expose exactly the reviewed Rustls builder typestate transition'

printf 'private TLS activation public API mutation tests passed\n'
