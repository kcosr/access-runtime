#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/access-foundation-boundaries.XXXXXX")
cleanup() {
    find "$TEST_ROOT" -type f -delete
    find "$TEST_ROOT" -depth -type d -empty -delete
}
trap cleanup EXIT INT TERM

mkdir -p "$TEST_ROOT/crates"
for crate in \
    access-async-contracts \
    access-execution-context \
    access-flow \
    access-flow-conformance \
    access-flow-relay \
    access-flow-tls \
    access-flow-unix \
    access-identity \
    access-processor-conformance \
    access-processor-protocol \
    access-processor-sdk \
    access-rpc-framing \
    access-rpc-session \
    access-tls-trust \
    credential-core
do
    cp -R "$SOURCE_ROOT/crates/$crate" "$TEST_ROOT/crates/"
done

check() {
    "$SOURCE_ROOT/scripts/check-access-foundation-boundaries.py" --root "$1"
}

check "$TEST_ROOT" >/dev/null

sed -i '/^\[dependencies\]/a tokio.workspace = true' \
    "$TEST_ROOT/crates/access-tls-trust/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'unreviewed access-tls-trust dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-tls-trust has forbidden dependencies' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-tls-trust/Cargo.toml" \
    "$TEST_ROOT/crates/access-tls-trust/Cargo.toml"

printf '\nfn leaked_private_config(_: rustls::ClientConfig) {}\n' \
    >>"$TEST_ROOT/crates/access-tls-trust/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'private Rustls client config outside the activation adapter was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-tls-trust/src/lib.rs' "$TEST_ROOT/failure.log"
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-tls-trust/src/lib.rs" \
    "$TEST_ROOT/crates/access-tls-trust/src/lib.rs"

sed -i '/^\[lints\]/i [dependencies]\nserde = "1"\n' \
    "$TEST_ROOT/crates/access-async-contracts/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'access-async-contracts dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-async-contracts has forbidden dependencies' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-async-contracts/Cargo.toml" \
    "$TEST_ROOT/crates/access-async-contracts/Cargo.toml"

for dependency in rustls-webpki x509-cert; do
    sed -i "/^\\[dependencies\\]/a $dependency.workspace = true" \
        "$TEST_ROOT/crates/access-flow-relay/Cargo.toml"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s foundation dependency outside access-flow-tls was accepted\n' \
            "$dependency" >&2
        exit 1
    fi
    grep -Fq 'access-flow-relay has forbidden dependencies' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/access-flow-relay/Cargo.toml" \
        "$TEST_ROOT/crates/access-flow-relay/Cargo.toml"
done

for dependency in rustls-webpki x509-cert; do
    sed -i "/^$dependency/d" \
        "$TEST_ROOT/crates/access-flow-tls/Cargo.toml"
    sed -i "/^\\[dev-dependencies\\]/a $dependency.workspace = true" \
        "$TEST_ROOT/crates/access-flow-tls/Cargo.toml"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s Access Flow TLS dev dependency was accepted\n' \
            "$dependency" >&2
        exit 1
    fi
    grep -Fq 'access-flow-tls has forbidden dev dependencies' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/access-flow-tls/Cargo.toml" \
        "$TEST_ROOT/crates/access-flow-tls/Cargo.toml"
done

for declaration in \
    'pub fn leaked_x509(_: x509_cert::Certificate) {}' \
    "pub fn leaked_webpki(_: webpki::EndEntityCert<'_>) {}"
do
    printf '\n%s\n' "$declaration" \
        >>"$TEST_ROOT/crates/access-flow-tls/src/lib.rs"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'private TLS activation type in public surface was accepted: %s\n' \
            "$declaration" >&2
        exit 1
    fi
    grep -Fq 'access-flow-tls/src/lib.rs' "$TEST_ROOT/failure.log"
    grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/access-flow-tls/src/lib.rs" \
        "$TEST_ROOT/crates/access-flow-tls/src/lib.rs"
done

cat >>"$TEST_ROOT/crates/access-flow/Cargo.toml" <<'EOF'

[target.'cfg(unix)'.dev-dependencies]
serde = "1"
EOF
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'target-scoped foundation dev dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow has forbidden dev dependencies' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow/Cargo.toml" \
    "$TEST_ROOT/crates/access-flow/Cargo.toml"

cat >>"$TEST_ROOT/crates/access-flow/Cargo.toml" <<'EOF'

[build-dependencies]
serde = "1"
EOF
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'top-level foundation build dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow has forbidden build dependencies' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow/Cargo.toml" \
    "$TEST_ROOT/crates/access-flow/Cargo.toml"

cat >>"$TEST_ROOT/crates/access-flow/Cargo.toml" <<'EOF'

[target.'cfg(unix)'.build-dependencies]
serde = "1"
EOF
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'target-scoped foundation build dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow has forbidden build dependencies' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow/Cargo.toml" \
    "$TEST_ROOT/crates/access-flow/Cargo.toml"

printf '\nuse tokio::net::UnixStream;\n' \
    >>"$TEST_ROOT/crates/access-flow-relay/src/engine.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'Unix source leakage in access-flow-relay was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow-relay/src/engine.rs' "$TEST_ROOT/failure.log"
grep -Fq 'leaks a Unix type' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow-relay/src/engine.rs" \
    "$TEST_ROOT/crates/access-flow-relay/src/engine.rs"

printf '\nuse tokio::net::UnixListener;\n' \
    >>"$TEST_ROOT/crates/access-rpc-framing/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'Unix source leakage in access-rpc-framing was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-rpc-framing/src/lib.rs' "$TEST_ROOT/failure.log"
grep -Fq 'leaks a Unix type' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-rpc-framing/src/lib.rs" \
    "$TEST_ROOT/crates/access-rpc-framing/src/lib.rs"

printf '\npub struct TlsAccessFlow;\n' \
    >>"$TEST_ROOT/crates/access-rpc-framing/src/tests.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'forbidden surface in tests.rs was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-rpc-framing/src/tests.rs' "$TEST_ROOT/failure.log"
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-rpc-framing/src/tests.rs" \
    "$TEST_ROOT/crates/access-rpc-framing/src/tests.rs"

mkdir -p "$TEST_ROOT/crates/access-flow/tests"
printf 'pub struct TlsAccessFlow;\n' \
    >"$TEST_ROOT/crates/access-flow/tests/remote_surface.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'forbidden surface in an auto-discovered integration test was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow/tests/remote_surface.rs' "$TEST_ROOT/failure.log"
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
find "$TEST_ROOT/crates/access-flow/tests" -type f -delete
find "$TEST_ROOT/crates/access-flow/tests" -depth -type d -empty -delete

mkdir -p "$TEST_ROOT/crates/access-flow/tests/target"
printf 'pub struct TlsAccessFlow;\n' \
    >"$TEST_ROOT/crates/access-flow/tests/target/main.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'forbidden surface in a nested target integration test was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow/tests/target/main.rs' "$TEST_ROOT/failure.log"
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
find "$TEST_ROOT/crates/access-flow/tests" -type f -delete
find "$TEST_ROOT/crates/access-flow/tests" -depth -type d -empty -delete

printf '\npub struct TlsAccessFlow; pub struct ClientConfig;\n' \
    >>"$TEST_ROOT/crates/access-flow-tls/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'forbidden concrete TLS configuration after an allowed token was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow-tls/src/lib.rs' "$TEST_ROOT/failure.log"
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow-tls/src/lib.rs" \
    "$TEST_ROOT/crates/access-flow-tls/src/lib.rs"

printf '\npub const client_auth: bool = true;\n' \
    >>"$TEST_ROOT/crates/access-flow-conformance/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'forbidden conformance client-auth surface was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow-conformance/src/lib.rs' "$TEST_ROOT/failure.log"
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow-conformance/src/lib.rs" \
    "$TEST_ROOT/crates/access-flow-conformance/src/lib.rs"

sed -i \
    '0,/conformance-fixtures/{/conformance-fixtures/d;}' \
    "$TEST_ROOT/crates/access-identity/src/context.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'default authenticated identity fixture was accepted\n' >&2
    exit 1
fi
grep -Fq 'conformance fixture from_conformance_fixture is available by default' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-identity/src/context.rs" \
    "$TEST_ROOT/crates/access-identity/src/context.rs"

sed -i \
    '/^    reservation: Arc<dyn CredentialBatchReservation>,$/a\\    endpoint: std::net::SocketAddr,' \
    "$TEST_ROOT/crates/credential-core/src/program.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'credential resolver transport field was accepted\n' >&2
    exit 1
fi
grep -Fq \
    'CredentialResolutionRequest couples credential semantics to a provider transport' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
    "$TEST_ROOT/crates/credential-core/src/program.rs"

transport_identifiers=(
    path
    socket
    socket_mode
    url
    uri
    endpoint
    provider_endpoint
    transport
    mode
    peer
    peer_check
    connection
    framing
    tls
    tls_config
    certificate
    client_auth
    remote_address
)

for field in "${transport_identifiers[@]}"
do
    sed -i \
        "s/pub struct ResolvedCredential(SecretMaterial);/pub struct ResolvedCredential { material: SecretMaterial, $field: String }/" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'ResolvedCredential transport field was accepted: %s\n' "$field" >&2
        exit 1
    fi
    grep -Fq \
        'ResolvedCredential couples credential semantics to a provider transport' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
done

for field in "${transport_identifiers[@]}"
do
    sed -i \
        "/^    reservation: Arc<dyn CredentialBatchReservation>,$/a\\    $field: String," \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'CredentialResolutionRequest transport field was accepted: %s\n' "$field" >&2
        exit 1
    fi
    grep -Fq \
        'CredentialResolutionRequest couples credential semantics to a provider transport' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
done

for accessor in "${transport_identifiers[@]}" socket_path
do
    cat >>"$TEST_ROOT/crates/credential-core/src/program.rs" <<EOF

impl ResolvedCredential {
    pub fn $accessor(&self) -> &str { "" }
}
EOF
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'ResolvedCredential transport accessor was accepted: %s\n' "$accessor" >&2
        exit 1
    fi
    grep -Fq \
        'ResolvedCredential couples credential semantics to a provider transport' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
done

for accessor in "${transport_identifiers[@]}" socket_path
do
    cat >>"$TEST_ROOT/crates/credential-core/src/program.rs" <<EOF

impl CredentialResolutionRequest {
    pub fn $accessor(&self) -> &str { "" }
}
EOF
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'CredentialResolutionRequest transport accessor was accepted: %s\n' "$accessor" >&2
        exit 1
    fi
    grep -Fq \
        'CredentialResolutionRequest couples credential semantics to a provider transport' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
done

for method in "${transport_identifiers[@]}"
do
    sed -i \
        "/^pub trait CredentialResolver:/,/^}/s/^}/    fn $method\\(&self\\);\\n}/" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'CredentialResolver transport method was accepted: %s\n' "$method" >&2
        exit 1
    fi
    grep -Fq \
        'CredentialResolver couples credential semantics to a provider transport' \
        "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
done

expect_credential_surface_rejected() {
    local name=$1
    local expected=$2
    local fragment=$3
    printf '\n%s\n' "$fragment" \
        >>"$TEST_ROOT/crates/credential-core/src/program.rs"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'credential surface scanner mutation was accepted: %s\n' "$name" >&2
        exit 1
    fi
    grep -Fq "$expected" "$TEST_ROOT/failure.log"
    cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
        "$TEST_ROOT/crates/credential-core/src/program.rs"
}

expect_credential_surface_rejected \
    comment-brace \
    'ResolvedCredential couples credential semantics to a provider transport' \
    $'impl ResolvedCredential {\n    const MARKER: () = (); // }\n    pub fn mode(&self) {}\n}'
expect_credential_surface_rejected \
    string-brace \
    'ResolvedCredential couples credential semantics to a provider transport' \
    $'impl ResolvedCredential {\n    const MARKER: &str = "}";\n    pub fn mode(&self) {}\n}'
expect_credential_surface_rejected \
    raw-string-brace \
    'ResolvedCredential couples credential semantics to a provider transport' \
    $'impl ResolvedCredential {\n    const MARKER: &str = r#"}"#;\n    pub fn mode(&self) {}\n}'
expect_credential_surface_rejected \
    attribute-brace \
    'ResolvedCredential couples credential semantics to a provider transport' \
    $'impl ResolvedCredential {\n    #[doc = "}"]\n    pub fn mode(&self) {}\n}'
expect_credential_surface_rejected \
    multiline-impl \
    'ResolvedCredential couples credential semantics to a provider transport' \
    $'impl\n    ResolvedCredential\n{\n    pub fn mode(&self) {}\n}'
expect_credential_surface_rejected \
    multiline-generic-where-impl \
    'CredentialResolutionRequest couples credential semantics to a provider transport' \
    $'impl<T>\n    CredentialResolutionRequest\nwhere\n    T: Sized,\n{\n    pub fn mode(&self) {}\n}'
expect_credential_surface_rejected \
    same-line-lifetime-impl \
    'CredentialResolutionRequest couples credential semantics to a provider transport' \
    "impl<'a> CredentialResolutionRequest<'a> {
    pub fn mode(&self) {}
}"
expect_credential_surface_rejected \
    multiline-trait-impl \
    'ResolvedCredential couples credential semantics to a provider transport' \
    $'impl\n    SomeTrait\nfor\n    ResolvedCredential\n{\n    pub fn mode(&self) {}\n}'

cat >>"$TEST_ROOT/crates/credential-core/src/lib.rs" <<'EOF'

impl ResolvedCredential {
    pub fn mode(&self) {}
}
EOF
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'cross-file credential transport impl was accepted\n' >&2
    exit 1
fi
grep -Fq \
    'ResolvedCredential couples credential semantics to a provider transport' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/credential-core/src/lib.rs" \
    "$TEST_ROOT/crates/credential-core/src/lib.rs"

python3 - "$TEST_ROOT/crates/credential-core/src/program.rs" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
marker = "pub trait CredentialResolver: Send + Sync {"
replacement = """pub
trait
CredentialResolver
:
Send + Sync
{
    #[doc = "}"]
    fn mode(&self);
"""
if text.count(marker) != 1:
    raise SystemExit("CredentialResolver declaration marker changed")
path.write_text(text.replace(marker, replacement, 1), encoding="utf-8")
PY
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'multiline CredentialResolver transport method was accepted\n' >&2
    exit 1
fi
grep -Fq \
    'CredentialResolver couples credential semantics to a provider transport' \
    "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/credential-core/src/program.rs" \
    "$TEST_ROOT/crates/credential-core/src/program.rs"

printf '\npub struct TlsAccessFlow;\n' >>"$TEST_ROOT/crates/access-flow/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'remote Access Flow surface was accepted\n' >&2
    exit 1
fi
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"

sed -i '$d' "$TEST_ROOT/crates/access-flow/src/lib.rs"

printf '\npub fn leaked_listener(_: tokio::net::TcpListener) {}\n' \
    >>"$TEST_ROOT/crates/access-flow-tls/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'public Tokio listener surface was accepted\n' >&2
    exit 1
fi
grep -Fq 'exposes a Tokio network type' "$TEST_ROOT/failure.log"
sed -i '$d' "$TEST_ROOT/crates/access-flow-tls/src/lib.rs"
sed -i '$d' "$TEST_ROOT/crates/access-flow-tls/src/lib.rs"

printf '\npub struct AWLF;\n' \
    >>"$TEST_ROOT/crates/access-flow-conformance/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'obsolete conformance transport surface was accepted\n' >&2
    exit 1
fi
grep -Fq 'has a forbidden surface' "$TEST_ROOT/failure.log"
cp "$SOURCE_ROOT/crates/access-flow-conformance/src/lib.rs" \
    "$TEST_ROOT/crates/access-flow-conformance/src/lib.rs"

sed -i '/^\[dependencies\]/a remote-client = { package = "reqwest", version = "0.12" }' \
    "$TEST_ROOT/crates/access-processor-conformance/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'unreviewed processor conformance dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-processor-conformance has forbidden dependencies' \
    "$TEST_ROOT/failure.log"
sed -i '/^remote-client = /d' \
    "$TEST_ROOT/crates/access-processor-conformance/Cargo.toml"

sed -i '/^\[dependencies\]/a remote-client = { package = "reqwest", version = "0.12" }' \
    "$TEST_ROOT/crates/access-flow-conformance/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'unreviewed conformance dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'access-flow-conformance has forbidden dependencies' "$TEST_ROOT/failure.log"
sed -i '/^remote-client = /d' \
    "$TEST_ROOT/crates/access-flow-conformance/Cargo.toml"

printf '\npub struct UnixCredentialSocket;\n' \
    >>"$TEST_ROOT/crates/credential-core/src/lib.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'Unix credential semantic surface was accepted\n' >&2
    exit 1
fi
grep -Fq 'couples a semantic contract to a concrete provider transport' \
    "$TEST_ROOT/failure.log"
sed -i '$d' "$TEST_ROOT/crates/credential-core/src/lib.rs"

mkdir -p "$TEST_ROOT/crates/credential-core/src/nested"
printf 'pub struct UnixCredentialSocket;\n' \
    >"$TEST_ROOT/crates/credential-core/src/nested/leak.rs"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'nested Unix credential semantic surface was accepted\n' >&2
    exit 1
fi
grep -Fq 'couples a semantic contract to a concrete provider transport' \
    "$TEST_ROOT/failure.log"
find "$TEST_ROOT/crates/credential-core/src/nested" -type f -delete
find "$TEST_ROOT/crates/credential-core/src/nested" -depth -type d -empty -delete

sed -i \
    '/^\[dependencies\]/a unix-adapter = { package = "access-flow-unix", path = "../access-flow-unix" }' \
    "$TEST_ROOT/crates/credential-core/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'aliased Unix credential semantic dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'couples semantic contracts to adapters' "$TEST_ROOT/failure.log"
sed -i '/^unix-adapter = /d' "$TEST_ROOT/crates/credential-core/Cargo.toml"

sed -i \
    '/^\[dependencies\]/a remote-client = { package = "reqwest", version = "0.12" }' \
    "$TEST_ROOT/crates/credential-core/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'aliased HTTPS credential dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'couples semantic contracts to adapters' "$TEST_ROOT/failure.log"
sed -i '/^remote-client = /d' "$TEST_ROOT/crates/credential-core/Cargo.toml"

for declaration in \
    'pub struct CredentialProviderPath(std::path::PathBuf);' \
    'pub struct RemoteCredentialProvider(std::net::TcpStream);' \
    'pub struct CredentialProviderHttpsUrl(String);' \
    'pub struct CredentialProviderTlsConfig;' \
    'pub struct CredentialProviderRequest { pub endpoint: http_access_types::CanonicalUrl, pub security: http_access_types::TransportSecurity }' \
    'pub struct CredentialProviderConnection { pub endpoint: std::net::SocketAddr }' \
    'pub struct CredentialProviderRequest { pub backend: CredentialBackend }'
do
    printf '\n%s\n' "$declaration" >>"$TEST_ROOT/crates/credential-core/src/tests.rs"
    if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
        printf 'credential provider transport surface was accepted: %s\n' \
            "$declaration" >&2
        exit 1
    fi
    grep -Fq 'couples a semantic contract to a concrete provider transport' \
        "$TEST_ROOT/failure.log"
    sed -i '$d' "$TEST_ROOT/crates/credential-core/src/tests.rs"
    sed -i '$d' "$TEST_ROOT/crates/credential-core/src/tests.rs"
done

sed -i '/^\[dependencies\]/a serde = "1"' \
    "$TEST_ROOT/crates/access-rpc-framing/Cargo.toml"
if check "$TEST_ROOT" >"$TEST_ROOT/failure.log" 2>&1; then
    printf 'forbidden framing dependency was accepted\n' >&2
    exit 1
fi
grep -Fq 'forbidden dependencies' "$TEST_ROOT/failure.log"

printf 'access foundation boundary checker tests passed\n'
