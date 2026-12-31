#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/mitm-tls-api-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/public-api.txt"
cat >"$BASELINE" <<'EOF'
[unrelated-before]
pub struct unrelated_before::MitmTlsSessionV3

[http-access-mitm]
pub struct http_access_mitm::UnrelatedConcreteDetails
impl http_access_mitm::UnrelatedConcreteDetails
pub fn http_access_mitm::UnrelatedConcreteDetails::open(tokio::net::TcpStream, &std::path::Path, rustls::ServerConfig)
#[non_exhaustive] pub enum http_access_mitm::MitmTlsError
pub http_access_mitm::MitmTlsError::ApplicationProtocol
pub http_access_mitm::MitmTlsError::CapacityExceeded
pub http_access_mitm::MitmTlsError::DeadlineExceeded
pub http_access_mitm::MitmTlsError::Handshake
pub http_access_mitm::MitmTlsError::InvalidIdentity
pub http_access_mitm::MitmTlsError::InvalidServerName
pub http_access_mitm::MitmTlsError::MissingServerName
pub http_access_mitm::MitmTlsError::ServerNameMismatch
pub http_access_mitm::MitmTlsError::ShuttingDown
pub http_access_mitm::MitmTlsError::Transport
impl core::fmt::Debug for http_access_mitm::MitmTlsError
#[non_exhaustive] pub enum http_access_mitm::MitmTlsSniFailurePhase
pub http_access_mitm::MitmTlsSniFailurePhase::ClientHello
pub http_access_mitm::MitmTlsSniFailurePhase::Handshake
pub http_access_mitm::MitmTlsSniFailurePhase::Identity
impl core::fmt::Debug for http_access_mitm::MitmTlsSniFailurePhase
pub struct http_access_mitm::MitmTlsSniFailure
impl http_access_mitm::MitmTlsSniFailure
pub const fn http_access_mitm::MitmTlsSniFailure::error(&self) -> http_access_mitm::MitmTlsError
pub const fn http_access_mitm::MitmTlsSniFailure::phase(&self) -> http_access_mitm::MitmTlsSniFailurePhase
pub const fn http_access_mitm::MitmTlsSniFailure::server_name(&self) -> core::option::Option<&http_access_types::CanonicalHost>
impl core::fmt::Debug for http_access_mitm::MitmTlsSniFailure
pub struct http_access_mitm::MitmTlsAcceptor
impl http_access_mitm::MitmTlsAcceptor
pub async fn http_access_mitm::MitmTlsAcceptor::accept_sni(&self, alloc::boxed::Box<dyn http_access_mitm::MitmTransport>, std::time::Instant) -> core::result::Result<http_access_mitm::MitmTlsSession, http_access_mitm::MitmTlsSniFailure>
pub const fn http_access_mitm::MitmTlsAcceptor::new(alloc::sync::Arc<http_access_mitm::MitmIdentityManager>, http_access_types::plan::HttpProtocolSet) -> Self
pub async fn http_access_mitm::MitmTlsAcceptor::prepare_connect(&self, &http_access_url::authority::CanonicalConnectTarget, std::time::Instant) -> core::result::Result<http_access_mitm::PreparedConnectTlsAcceptor, http_access_mitm::MitmTlsError>
pub const fn http_access_mitm::MitmTlsAcceptor::protocols(&self) -> &http_access_types::plan::HttpProtocolSet
impl core::fmt::Debug for http_access_mitm::MitmTlsAcceptor
pub struct http_access_mitm::PreparedConnectTlsAcceptor
impl http_access_mitm::PreparedConnectTlsAcceptor
pub async fn http_access_mitm::PreparedConnectTlsAcceptor::accept(self, alloc::boxed::Box<dyn http_access_mitm::MitmTransport>) -> core::result::Result<http_access_mitm::MitmTlsSession, http_access_mitm::MitmTlsError>
impl core::fmt::Debug for http_access_mitm::PreparedConnectTlsAcceptor
pub struct http_access_mitm::MitmTlsSession
impl http_access_mitm::MitmTlsSession
pub fn http_access_mitm::MitmTlsSession::poll_flush(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>) -> core::task::poll::Poll<core::io::error::Result<()>>
pub fn http_access_mitm::MitmTlsSession::poll_read(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>, &mut [u8]) -> core::task::poll::Poll<core::io::error::Result<usize>>
pub fn http_access_mitm::MitmTlsSession::poll_shutdown(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>) -> core::task::poll::Poll<core::io::error::Result<()>>
pub fn http_access_mitm::MitmTlsSession::poll_write(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>, &[u8]) -> core::task::poll::Poll<core::io::error::Result<usize>>
pub const fn http_access_mitm::MitmTlsSession::protocol(&self) -> http_access_types::plan::HttpProtocol
pub const fn http_access_mitm::MitmTlsSession::sni(&self) -> core::option::Option<&http_access_types::CanonicalHost>
pub const fn http_access_mitm::MitmTlsSession::static_identity_id(&self) -> core::option::Option<&http_access_mitm::StaticTlsIdentityId>
impl core::fmt::Debug for http_access_mitm::MitmTlsSession
pub struct http_access_mitm::ActivatedStaticTlsIdentity
impl http_access_mitm::ActivatedStaticTlsIdentity
pub const fn http_access_mitm::ActivatedStaticTlsIdentity::id(&self) -> &http_access_mitm::StaticTlsIdentityId
impl core::clone::Clone for http_access_mitm::ActivatedStaticTlsIdentity
impl core::fmt::Debug for http_access_mitm::ActivatedStaticTlsIdentity
pub struct http_access_mitm::StaticTlsAcceptor
impl http_access_mitm::StaticTlsAcceptor
pub async fn http_access_mitm::StaticTlsAcceptor::accept(&self, alloc::boxed::Box<dyn http_access_mitm::MitmTransport>, std::time::Instant) -> core::result::Result<http_access_mitm::MitmTlsSession, http_access_mitm::MitmTlsError>
pub fn http_access_mitm::StaticTlsAcceptor::new(http_access_mitm::ActivatedStaticTlsIdentity, alloc::vec::Vec<http_access_mitm::ActivatedStaticTlsIdentity>, alloc::vec::Vec<(http_access_types::CanonicalHost, http_access_mitm::StaticTlsIdentityId)>, http_access_types::plan::HttpProtocolSet) -> core::result::Result<Self, http_access_mitm::MitmTlsError>
pub const fn http_access_mitm::StaticTlsAcceptor::protocols(&self) -> &http_access_types::plan::HttpProtocolSet
impl core::fmt::Debug for http_access_mitm::StaticTlsAcceptor
pub struct http_access_mitm::StaticTlsIdentity
impl http_access_mitm::StaticTlsIdentity
pub fn http_access_mitm::StaticTlsIdentity::activate(self) -> core::result::Result<http_access_mitm::ActivatedStaticTlsIdentity, http_access_mitm::MitmTlsError>
pub fn http_access_mitm::StaticTlsIdentity::from_files(http_access_mitm::StaticTlsIdentityId, http_access_mitm::TrustedIdentityFiles) -> core::result::Result<Self, http_access_mitm::MitmTlsError>
pub const fn http_access_mitm::StaticTlsIdentity::id(&self) -> &http_access_mitm::StaticTlsIdentityId
impl core::fmt::Debug for http_access_mitm::StaticTlsIdentity
pub struct http_access_mitm::StaticTlsIdentityId(_)
impl http_access_mitm::StaticTlsIdentityId
pub fn http_access_mitm::StaticTlsIdentityId::as_str(&self) -> &str
pub fn http_access_mitm::StaticTlsIdentityId::new(impl core::convert::Into<alloc::string::String>) -> core::result::Result<Self, http_access_types::identity::ContractError>
impl core::fmt::Debug for http_access_mitm::StaticTlsIdentityId
pub trait http_access_mitm::MitmTransport: core::marker::Send + 'static
pub fn http_access_mitm::MitmTransport::poll_flush(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>) -> core::task::poll::Poll<core::io::error::Result<()>>
pub fn http_access_mitm::MitmTransport::poll_read(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>, &mut [u8]) -> core::task::poll::Poll<core::io::error::Result<usize>>
pub fn http_access_mitm::MitmTransport::poll_shutdown(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>) -> core::task::poll::Poll<core::io::error::Result<()>>
pub fn http_access_mitm::MitmTransport::poll_write(core::pin::Pin<&mut Self>, &mut core::task::wake::Context<'_>, &[u8]) -> core::task::poll::Poll<core::io::error::Result<usize>>

[unrelated-after]
pub struct unrelated_after::MitmTlsAcceptorV4
EOF

runner() {
    MITM_TLS_API_BASELINE=$1 "$ROOT/scripts/check-mitm-tls-api.py"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
EXPECTED_SUMMARY=$(python3 -c '
import runpy
import sys

module = runpy.run_path(sys.argv[1])
type_count = len(module["TYPE_KINDS"])
method_count = sum(len(methods) for methods in module["EXPECTED_METHODS"].values())
print(f"C03 MITM TLS public API boundary passed ({type_count} versionless types, {method_count} exact methods)")
' "$ROOT/scripts/check-mitm-tls-api.py")
grep -Fq "$EXPECTED_SUMMARY" "$TEST_ROOT/pass.log"

expect_failure() {
    local baseline=$1
    local description=$2
    local expected=$3
    if runner "$baseline" >"$TEST_ROOT/failure.log" 2>&1; then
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

mutate() {
    local name=$1
    cp "$BASELINE" "$TEST_ROOT/$name.txt"
    printf '%s' "$TEST_ROOT/$name.txt"
}

missing=$(mutate missing)
sed -i '/MitmTransport::poll_flush/d' "$missing"
expect_failure "$missing" 'missing required transport poll method' \
    'missing required MitmTransport API'

into_inner=$(mutate into-inner)
sed -i '/MitmTlsSession::protocol/i\pub fn http_access_mitm::MitmTlsSession::into_inner(self) -> tokio::net::TcpStream' \
    "$into_inner"
expect_failure "$into_inner" 'raw inner-stream extraction API' \
    'unexpected MitmTlsSession API'

clone=$(mutate clone)
sed -i '/impl core::fmt::Debug for http_access_mitm::MitmTlsSession/i\impl core::clone::Clone for http_access_mitm::MitmTlsSession\
pub fn http_access_mitm::MitmTlsSession::clone(&self) -> http_access_mitm::MitmTlsSession' \
    "$clone"
expect_failure "$clone" 'direct Clone API' \
    'Clone API is forbidden for MitmTlsSession'

for leak in \
    'tokio::net::TcpStream' \
    'rustls::ServerConfig' \
    'std::path::PathBuf'
do
    concrete=$(mutate "concrete-${leak//[^A-Za-z]/-}")
    sed -i "/MitmTlsSession::protocol/i\\pub fn http_access_mitm::MitmTlsSession::concrete_leak(&self) -> $leak" \
        "$concrete"
    expect_failure "$concrete" "concrete $leak leak" \
        'TLS API exposes forbidden concrete detail'
done

versioned=$(mutate versioned)
sed -i '/pub struct http_access_mitm::MitmTlsSession/a\pub type http_access_mitm::MitmTlsSessionV3 = http_access_mitm::MitmTlsSession' \
    "$versioned"
expect_failure "$versioned" 'versioned TLS alias' \
    'unexpected versioned or aliased TLS type: MitmTlsSessionV3'

differently_prefixed=$(mutate differently-prefixed)
sed -i '/pub struct http_access_mitm::MitmTlsSession/i\pub struct http_access_mitm::InboundTlsV3Config' \
    "$differently_prefixed"
expect_failure "$differently_prefixed" 'differently prefixed versioned TLS type' \
    'unexpected versioned or aliased TLS type: InboundTlsV3Config'

printf 'C03 MITM TLS public API mutation tests passed\n'
