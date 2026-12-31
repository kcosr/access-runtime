use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use access_tls_trust::{
    TlsClientTrustMode, TlsTrustGeneration, prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use credential_core::{
    BoxCredentialFuture, CredentialAllocationClass, CredentialBatchReservation,
    CredentialBufferContext, CredentialBufferError, CredentialCancellation, CredentialDescriptor,
    CredentialError, CredentialExactBuffer, CredentialLimits, CredentialProfile, CredentialProgram,
    CredentialPurpose, CredentialRequestSession, CredentialResolutionRequest, CredentialResolver,
    CredentialResourceProjection, ManagedCredentialRedeemer, ManagedLeaseAuthority,
    ManagedLeaseRenewal, ManagedRedemptionRequest, ManagedStreamLeaseGrant, ManagedTlsVersion,
    RedeemedManagedCredential, ResolvedCredential,
};
use http_access_runtime::{
    AddressGrant, BodyBounds, BodyBudget, BodyRetention, BodyStorageAccounting,
    BodyStorageChargeError, BoxFuture, Clock, DurableAuditChallenge, DurableAuditEvent,
    DurableAuditReservation, DurableAuditSink, DurableTerminalAuditChallenge,
    DurableTerminalAuditEvent, DurableTerminalAuditReceipt, ForwardingAdmission,
    ForwardingCancellation, ForwardingDeliveryCompletion, ForwardingLocalResponse,
    ForwardingObservation, ForwardingRequestHead, ForwardingResponse, ForwardingResponseHead,
    ForwardingSourceCompletion, HostEnforcer, ManagedAuthorityCheck, ManagedDecision,
    ManagedExpiryAuthority, ManagedForwardingAdmission, ManagedForwardingExecutor,
    ManagedForwardingResources, ManagedForwardingServices, ManagedHandleRegistration,
    ManagedNetworkPolicy, ManagedNetworkPolicyRegistration, ManagedPlanTemplate,
    ManagedValidationContext, NetworkAddressClass, ObservationDelivery, ObservationRecord,
    PendingTerminalAuditRecord, RuntimeBody, RuntimeError, RuntimeRequest, RuntimeResourceLimits,
    SnapshotLease, SnapshotLeaseInput, SnapshotRegistries, TerminalAuditReconciliation,
    TlsTrustRegistration,
};
use http_access_types::{
    AuditEventBinding, BodyFraming, BodyLimits, BodyMetadata, BodyRepresentation,
    CanonicalAuthority, CanonicalHost, CanonicalUrl, ClientTlsIntent, CredentialMutation,
    CredentialRef, DecisionProvenance, DecisionReason, DecisionReasonCategory, EffectivePolicy,
    ForwardingPlan, ForwardingPlanInput, HeaderField, HttpMethod, HttpProtocol, HttpScheme,
    HttpVersion, IngressMode, ManagedNetworkPolicyRef, ManagedWireDecision, PolicyGeneration,
    PolicyHeaderFacts, RedirectPolicy, ReleaseHandleBinding, ReleaseHandleBindingInput,
    RequestBodyPolicy, Route, SnapshotIdentity, StableId, StageTimeouts, TerminalAuditEventBinding,
    TerminalAuditResult, TlsRootsRef, TlsTrust, TrailerPolicy, TransportSecurity, UpgradePolicy,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const ROOT_CERT_DER_BASE64: &str = "MIIBmTCCAT+gAwIBAgIUZTY7gd0bsvbLsypREqpuTpyA8U4wCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPU21va2UgVGVzdCBSb290MB4XDTI2MDcxNzA2NDYxMVoXDTM2MDcxNDA2NDYxMVowGjEYMBYGA1UEAwwPU21va2UgVGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEkz3ee9c7otkYj+0LnQyfaXwbIGfB/x6mgCeImhJfCan6lrIVor01M2F2AKdCYQtF+FxVRisBeoEf5KEqGpDE6NjMGEwHQYDVR0OBBYEFOo+9OR2oO+MDd9XuhWhwu8/BWkpMB8GA1UdIwQYMBaAFOo+9OR2oO+MDd9XuhWhwu8/BWkpMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCICIK/3ZXh3kxMRqHJ4L2rfu8Aj68pLiah9NMoESIuI1NAiEAva5ZmrrXv/vKY7PG+ZwH7V9T6cCe8QJI3WhvjRkmoK0=";
const SERVER_CERT_DER_BASE64: &str = "MIIBuTCCAV6gAwIBAgIUUPThSDZARDegxPvzHCH5D0wPudIwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPU21va2UgVGVzdCBSb290MB4XDTI2MDcxNzA2NDYxMVoXDTM2MDcxNDA2NDYxMVowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqiSZ+Ynk6xv7zMJUGPaikTjBO722G7lvalAGMC/b6IPUvLK13V4yr10chC9rnvtZtji95pWtBnOxFVyUfD1+f6OBhzCBhDAPBgNVHREECDAGhwR/AAABMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB0GA1UdDgQWBBQVb4r+74IBIF6/LvzocBQaYdGOFjAfBgNVHSMEGDAWgBTqPvTkdqDvjA3fV7oVocLvPwVpKTAKBggqhkjOPQQDAgNJADBGAiEAl4RzyAwJjJLXjFWsEuh+sdIO+UCvoeOXsz5Ag8Jia34CIQCLfyXwkuwQjbLiIP3EqpK9tU8HB0D5MKjNkVuQ5JFHBA==";
const SERVER_KEY_DER_BASE64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvDJf5mJeN4HNtk0owlEnr4XFMyXqDRrG1g4wJLumk4ShRANCAASqJJn5ieTrG/vMwlQY9qKROME7vbYbuW9qUAYwL9vog9S8srXdXjKvXRyEL2ue+1m2OL3mla0Gc7EVXJR8PX5/";
const SERVER_SPKI_SHA256: [u8; 32] = [
    0x77, 0x33, 0x75, 0x83, 0x51, 0x69, 0xcb, 0x5f, 0x9c, 0x7d, 0x0a, 0x8e, 0xbf, 0xa7, 0x66, 0x73,
    0xa6, 0x7f, 0xab, 0x03, 0xe9, 0x87, 0x84, 0x9c, 0x17, 0x74, 0x1b, 0x64, 0x45, 0x05, 0x03, 0x6d,
];
const SECRET: &[u8] = b"smoke-secret";

struct TestBodyStorageAccounting;

impl BodyStorageAccounting for TestBodyStorageAccounting {
    fn try_charge(&self, _bytes: usize) -> Result<(), BodyStorageChargeError> {
        Ok(())
    }

    fn allocation_failed(&self, _requested_capacity: usize) {}

    fn release(&self, _bytes: usize) {}
}

fn test_body_storage_accounting() -> Arc<dyn BodyStorageAccounting> {
    Arc::new(TestBodyStorageAccounting)
}

#[derive(Debug, Eq, PartialEq)]
struct RecordedLocalResponse {
    status: u16,
    body: &'static str,
}

struct LocalFailureObservation {
    responses: Arc<Mutex<Vec<RecordedLocalResponse>>>,
}

impl ForwardingObservation for LocalFailureObservation {
    fn request_head_preparation_failed(&mut self) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn request_head(
        &mut self,
        _record: ObservationRecord,
        _head: &ForwardingRequestHead,
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn request_body(&mut self, _record: ObservationRecord, _bytes: &[u8]) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn request_trailers(
        &mut self,
        _record: ObservationRecord,
        _field_count: usize,
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn request_source_complete(&mut self, _completion: ForwardingSourceCompletion) {}

    fn local_response(&mut self, response: &ForwardingLocalResponse) -> ObservationDelivery {
        self.responses
            .lock()
            .expect("local response recorder is healthy")
            .push(RecordedLocalResponse {
                status: response.status(),
                body: response.body(),
            });
        ObservationDelivery::Accepted
    }

    fn response_head(
        &mut self,
        _record: ObservationRecord,
        _head: &ForwardingResponseHead,
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn response_body(&mut self, _record: ObservationRecord, _bytes: &[u8]) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn response_trailers(
        &mut self,
        _record: ObservationRecord,
        _trailers: &[HeaderField],
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn response_source_complete(&mut self, _completion: ForwardingSourceCompletion) {}

    fn delivery_complete(&mut self, _completion: ForwardingDeliveryCompletion) {}
}

#[derive(Clone)]
struct SystemClock {
    started: Instant,
}

impl SystemClock {
    fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn monotonic_millis(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn unix_millis(&self) -> u64 {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("wall clock is after the Unix epoch")
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
        let delay = deadline_millis.saturating_sub(self.monotonic_millis());
        Box::pin(tokio::time::sleep(Duration::from_millis(delay)))
    }
}

struct ExactBuffer(Vec<u8>);

impl CredentialExactBuffer for ExactBuffer {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

struct BufferAuthority;

impl CredentialBatchReservation for BufferAuthority {
    fn allocate_exact(
        &self,
        _class: CredentialAllocationClass,
        len: usize,
    ) -> Result<Box<dyn CredentialExactBuffer>, CredentialBufferError> {
        Ok(Box::new(ExactBuffer(vec![0; len])))
    }
}

impl CredentialBufferContext for BufferAuthority {
    fn projected_maximum_allocation_bytes(
        &self,
        _class: CredentialAllocationClass,
        maximum_payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        u64::try_from(maximum_payload_bytes).map_err(|_| CredentialBufferError::AllocationFailed)
    }

    fn projected_maximum_conversion_bytes(
        &self,
        maximum_rendered_values: usize,
        maximum_rendered_payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        maximum_rendered_values
            .checked_mul(std::mem::size_of::<usize>())
            .and_then(|value| value.checked_add(maximum_rendered_payload_bytes))
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(CredentialBufferError::AllocationFailed)
    }

    fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError> {
        Ok(u64::try_from(std::mem::size_of::<Self>()).unwrap_or(1))
    }

    fn reserve_batch(
        &self,
        _projection: CredentialResourceProjection,
        _composed_process_peak_bytes: u64,
    ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError> {
        Ok(Arc::new(BufferAuthority))
    }
}

struct FixedResolver;

impl CredentialResolver for FixedResolver {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        _cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let mut writer = request.material_writer(SECRET.len())?;
            writer.as_mut_bytes().copy_from_slice(SECRET);
            writer.finish()
        })
    }
}

struct NeverCancelled;

impl CredentialCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }
}

struct Redeemer {
    program: Mutex<Option<CredentialProgram>>,
    expected_endpoint: SocketAddr,
    delay: Duration,
    fail: bool,
}

impl ManagedCredentialRedeemer for Redeemer {
    fn redeem(
        &self,
        request: ManagedRedemptionRequest,
    ) -> BoxCredentialFuture<'_, Result<RedeemedManagedCredential, CredentialError>> {
        assert_connection_evidence(&request, self.expected_endpoint);
        let program = self
            .program
            .lock()
            .expect("credential program lock is healthy")
            .take();
        let delay = self.delay;
        let fail = self.fail;
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if fail {
                return Err(CredentialError::AuthorityRejected);
            }
            let rendered = program
                .ok_or(CredentialError::AuthorityRejected)?
                .execute(&FixedResolver, &NeverCancelled)
                .await?;
            RedeemedManagedCredential::new(&request, rendered)
        })
    }
}

fn assert_connection_evidence(request: &ManagedRedemptionRequest, expected_endpoint: SocketAddr) {
    let evidence = request.connection();
    assert_eq!(evidence.selected_endpoint(), expected_endpoint);
    assert_eq!(evidence.authenticated_name().as_str(), "127.0.0.1");
    assert_eq!(evidence.tls_version(), ManagedTlsVersion::Tls13);
    assert_eq!(evidence.negotiated_alpn(), HttpProtocol::Http1);
    assert_eq!(evidence.leaf_spki_sha256(), &SERVER_SPKI_SHA256);
}

struct CountingRedeemer {
    calls: Arc<AtomicUsize>,
}

impl ManagedCredentialRedeemer for CountingRedeemer {
    fn redeem(
        &self,
        _request: ManagedRedemptionRequest,
    ) -> BoxCredentialFuture<'_, Result<RedeemedManagedCredential, CredentialError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(CredentialError::AuthorityRejected) })
    }
}

struct OneUseRedeemer {
    program: Mutex<Option<CredentialProgram>>,
    expected_endpoint: SocketAddr,
    consumed: Mutex<Option<(StableId, u64, ReleaseHandleBinding)>>,
    calls: AtomicUsize,
}

impl ManagedCredentialRedeemer for OneUseRedeemer {
    fn redeem(
        &self,
        request: ManagedRedemptionRequest,
    ) -> BoxCredentialFuture<'_, Result<RedeemedManagedCredential, CredentialError>> {
        assert_connection_evidence(&request, self.expected_endpoint);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let handles = request.handles();
        assert_eq!(handles.len(), 1, "the fixture has one managed handle");
        let handle = &handles[0];
        let exact = (
            handle.handle_id().clone(),
            handle.handle_version(),
            handle.binding(),
        );
        let mut consumed = self.consumed.lock().expect("one-use ledger is healthy");
        if let Some(previous) = consumed.as_ref() {
            assert_eq!(
                previous, &exact,
                "the second request replays the exact handle"
            );
            return Box::pin(async { Err(CredentialError::AuthorityRejected) });
        }
        *consumed = Some(exact);
        drop(consumed);
        let program = self
            .program
            .lock()
            .expect("credential program lock is healthy")
            .take();
        Box::pin(async move {
            let rendered = program
                .ok_or(CredentialError::AuthorityRejected)?
                .execute(&FixedResolver, &NeverCancelled)
                .await?;
            RedeemedManagedCredential::new(&request, rendered)
        })
    }
}

struct Expiry;

impl ManagedExpiryAuthority for Expiry {
    fn validate(&self, check: &ManagedAuthorityCheck<'_>) -> Result<(), RuntimeError> {
        let now = unix_millis();
        let maximum = now
            .checked_add(check.maximum_lease_millis())
            .ok_or(RuntimeError::DeadlineExceeded)?;
        if check.expires_at_unix_millis() <= now || check.expires_at_unix_millis() > maximum {
            return Err(RuntimeError::DeadlineExceeded);
        }
        Ok(())
    }
}

struct AuditCounts {
    started: AtomicUsize,
    terminal: AtomicUsize,
    terminal_results: Mutex<Vec<TerminalAuditResult>>,
    order: Arc<SessionOrder>,
    require_peer_eof: bool,
}

impl DurableAuditSink for AuditCounts {
    fn commit_started<'a>(
        &'a self,
        _event: &'a DurableAuditEvent,
        challenge: DurableAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(challenge.acknowledge()) })
    }

    fn commit_terminal<'a>(
        &'a self,
        event: &'a DurableTerminalAuditEvent,
        challenge: DurableTerminalAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
        Box::pin(async move {
            if self.require_peer_eof {
                tokio::time::timeout(Duration::from_secs(1), async {
                    while !self.order.peer_eof.load(Ordering::Acquire) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("terminal audit must follow timely peer EOF");
            }
            self.terminal_results
                .lock()
                .expect("terminal result lock is healthy")
                .push(event.result());
            self.terminal.fetch_add(1, Ordering::SeqCst);
            Ok(challenge.acknowledge())
        })
    }

    fn reconcile_terminal(
        &self,
        _pending: PendingTerminalAuditRecord,
        _result: TerminalAuditResult,
    ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
        Box::pin(async { Err(RuntimeError::ServiceFailure) })
    }
}

struct FailingStartedAudit {
    calls: AtomicUsize,
}

impl DurableAuditSink for FailingStartedAudit {
    fn commit_started<'a>(
        &'a self,
        _event: &'a DurableAuditEvent,
        _challenge: DurableAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(RuntimeError::ServiceFailure) })
    }

    fn commit_terminal<'a>(
        &'a self,
        _event: &'a DurableTerminalAuditEvent,
        _challenge: DurableTerminalAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
        panic!("terminal audit is unreachable when started audit fails")
    }

    fn reconcile_terminal(
        &self,
        _pending: PendingTerminalAuditRecord,
        _result: TerminalAuditResult,
    ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
        Box::pin(async { Err(RuntimeError::ServiceFailure) })
    }
}

#[derive(Clone, Copy)]
struct DurableFakeRow {
    started: AuditEventBinding,
    terminal: Option<TerminalAuditEventBinding>,
}

#[derive(Clone, Default)]
struct DurableFakeLedger {
    rows: Arc<Mutex<Vec<DurableFakeRow>>>,
    fail_started_after_insert: Arc<AtomicBool>,
    terminalizations: Arc<AtomicUsize>,
}

impl DurableFakeLedger {
    fn insert_then_error() -> Self {
        Self {
            rows: Arc::new(Mutex::new(Vec::new())),
            fail_started_after_insert: Arc::new(AtomicBool::new(true)),
            terminalizations: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn only_pending(&self) -> PendingTerminalAuditRecord {
        let rows = self.rows.lock().expect("durable fake ledger is healthy");
        assert_eq!(rows.len(), 1, "one started row is durable");
        assert!(rows[0].terminal.is_none(), "the row remains pending");
        PendingTerminalAuditRecord::from_started_event_binding(rows[0].started)
    }
}

impl DurableAuditSink for DurableFakeLedger {
    fn commit_started<'a>(
        &'a self,
        event: &'a DurableAuditEvent,
        challenge: DurableAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
        {
            let mut rows = self.rows.lock().expect("durable fake ledger is healthy");
            if rows.iter().any(|row| row.started == event.binding()) {
                return Box::pin(async { Err(RuntimeError::AuditConflict) });
            }
            rows.push(DurableFakeRow {
                started: event.binding(),
                terminal: None,
            });
        }
        if self.fail_started_after_insert.swap(false, Ordering::SeqCst) {
            drop(challenge);
            return Box::pin(async { Err(RuntimeError::ServiceFailure) });
        }
        Box::pin(async move { Ok(challenge.acknowledge()) })
    }

    fn commit_terminal<'a>(
        &'a self,
        event: &'a DurableTerminalAuditEvent,
        challenge: DurableTerminalAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
        let expected = event.binding();
        let result = {
            let mut rows = self.rows.lock().expect("durable fake ledger is healthy");
            let row = rows
                .iter_mut()
                .find(|row| row.started == event.pending().started_event_binding())
                .ok_or(RuntimeError::ServiceFailure);
            match row {
                Ok(row) if row.terminal.is_none() => {
                    row.terminal = Some(expected);
                    self.terminalizations.fetch_add(1, Ordering::SeqCst);
                    Ok(challenge.acknowledge())
                }
                Ok(row) if row.terminal == Some(expected) => Ok(challenge.acknowledge()),
                Ok(_) => Err(RuntimeError::AuditConflict),
                Err(error) => Err(error),
            }
        };
        Box::pin(async move { result })
    }

    fn reconcile_terminal(
        &self,
        pending: PendingTerminalAuditRecord,
        result: TerminalAuditResult,
    ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
        let result = pending.terminal_binding(result).and_then(|expected| {
            let mut rows = self.rows.lock().expect("durable fake ledger is healthy");
            let row = rows
                .iter_mut()
                .find(|row| row.started == pending.started_event_binding())
                .ok_or(RuntimeError::ServiceFailure)?;
            match row.terminal {
                None => {
                    row.terminal = Some(expected);
                    self.terminalizations.fetch_add(1, Ordering::SeqCst);
                    Ok(TerminalAuditReconciliation::Committed)
                }
                Some(stored) if stored == expected => {
                    Ok(TerminalAuditReconciliation::AlreadyCommitted)
                }
                Some(_) => Err(RuntimeError::AuditConflict),
            }
        });
        Box::pin(async move { result })
    }
}

struct Admission;

impl ManagedForwardingAdmission for Admission {
    fn acquire<'a>(
        &'a self,
        plan: &'a ForwardingPlan,
    ) -> BoxFuture<'a, Result<ForwardingAdmission, RuntimeError>> {
        Box::pin(async move {
            Ok(ForwardingAdmission::new(
                plan,
                test_body_storage_accounting(),
                (),
            ))
        })
    }
}

struct CountingAdmission {
    calls: Arc<AtomicUsize>,
}

impl ManagedForwardingAdmission for CountingAdmission {
    fn acquire<'a>(
        &'a self,
        plan: &'a ForwardingPlan,
    ) -> BoxFuture<'a, Result<ForwardingAdmission, RuntimeError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(ForwardingAdmission::new(
                plan,
                test_body_storage_accounting(),
                (),
            ))
        })
    }
}

struct DelayedAdmission(Duration);

impl ManagedForwardingAdmission for DelayedAdmission {
    fn acquire<'a>(
        &'a self,
        plan: &'a ForwardingPlan,
    ) -> BoxFuture<'a, Result<ForwardingAdmission, RuntimeError>> {
        Box::pin(async move {
            tokio::time::sleep(self.0).await;
            Ok(ForwardingAdmission::new(
                plan,
                test_body_storage_accounting(),
                (),
            ))
        })
    }
}

#[derive(Default)]
struct SessionOrder {
    lease_claimed: AtomicBool,
    peer_eof: AtomicBool,
}

struct LeaseAuthority {
    order: Arc<SessionOrder>,
    claim_delay: Duration,
}

struct SlidingRenewalAuthority {
    order: Arc<SessionOrder>,
    renewals: Arc<AtomicUsize>,
    claim_millis: Arc<AtomicU64>,
    clock: Arc<SystemClock>,
}

struct InvalidRenewalAuthority {
    order: Arc<SessionOrder>,
    renewals: Arc<AtomicUsize>,
}

impl ManagedLeaseAuthority for InvalidRenewalAuthority {
    fn claim<'a>(
        &'a self,
        initial: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>> {
        self.order.lease_claimed.store(true, Ordering::Release);
        Box::pin(async move { duplicate_grant(initial) })
    }

    fn renew<'a>(
        &'a self,
        current: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>> {
        self.renewals.fetch_add(1, Ordering::SeqCst);
        let stale = duplicate_grant(current).map(ManagedLeaseRenewal::Renewed);
        Box::pin(async move { stale })
    }
}

impl ManagedLeaseAuthority for SlidingRenewalAuthority {
    fn claim<'a>(
        &'a self,
        initial: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>> {
        self.order.lease_claimed.store(true, Ordering::Release);
        self.claim_millis
            .store(self.clock.monotonic_millis(), Ordering::Release);
        Box::pin(async move { duplicate_grant(initial) })
    }

    fn renew<'a>(
        &'a self,
        current: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>> {
        self.renewals.fetch_add(1, Ordering::SeqCst);
        let renewed = ManagedStreamLeaseGrant::new(
            current.lease_id().clone(),
            current.lease_version(),
            current.renewal_revision() + 1,
            current.expires_at_unix_millis(),
            current.remaining_lifetime_millis(),
            current.check_interval_millis(),
            current.termination_grace_millis(),
        )
        .map(ManagedLeaseRenewal::Renewed);
        Box::pin(async move { renewed })
    }
}

impl ManagedLeaseAuthority for LeaseAuthority {
    fn claim<'a>(
        &'a self,
        initial: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>> {
        self.order.lease_claimed.store(true, Ordering::Release);
        let delay = self.claim_delay;
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            duplicate_grant(initial)
        })
    }

    fn renew<'a>(
        &'a self,
        _current: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>> {
        Box::pin(async { Ok(ManagedLeaseRenewal::Revoked) })
    }
}

fn duplicate_grant(
    grant: &ManagedStreamLeaseGrant,
) -> Result<ManagedStreamLeaseGrant, CredentialError> {
    ManagedStreamLeaseGrant::new(
        grant.lease_id().clone(),
        grant.lease_version(),
        grant.renewal_revision(),
        grant.expires_at_unix_millis(),
        grant.remaining_lifetime_millis(),
        grant.check_interval_millis(),
        grant.termination_grace_millis(),
    )
}

struct TestState {
    request: RuntimeRequest,
    snapshot: SnapshotLease,
    context: ManagedValidationContext,
    decision: ManagedWireDecision,
    decision_wire: Vec<u8>,
    program: CredentialProgram,
}

fn positive_state(port: u16, clock: Arc<SystemClock>) -> TestState {
    positive_state_with_connect_timeout(port, clock, 5_000)
}

fn positive_state_with_connect_timeout(
    port: u16,
    clock: Arc<SystemClock>,
    connect_timeout_millis: u64,
) -> TestState {
    positive_state_with_timeouts(port, clock, connect_timeout_millis, 10_000)
}

fn positive_state_with_timeouts(
    port: u16,
    clock: Arc<SystemClock>,
    connect_timeout_millis: u64,
    request_lifetime_millis: u64,
) -> TestState {
    let generation = PolicyGeneration::new(1).expect("generation is nonzero");
    let identity = SnapshotIdentity::new();
    let request = request_with_lifetime(port, Arc::clone(&clock), request_lifetime_millis);
    let request_binding = request.binding().expect("request is unconsumed");
    let credential_id = StableId::new("smoke-credential").expect("stable identifier");
    let credential = CredentialRef::new(identity.clone(), credential_id.clone(), 1)
        .expect("credential reference is valid");

    let root_der = base64::engine::general_purpose::STANDARD
        .decode(ROOT_CERT_DER_BASE64)
        .expect("fixed certificate is valid base64");
    let prepared_trust = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        TlsTrustGeneration::new(generation.get()).expect("generation is nonzero"),
        &[],
        std::slice::from_ref(&root_der),
    )
    .expect("fixture certificate prepares as custom trust");
    let trust_registration = TlsTrustRegistration::custom(
        identity.clone(),
        StableId::new("smoke-roots").expect("stable identifier"),
        1,
        prepared_trust,
    )
    .expect("custom trust registration is valid");
    let TlsTrust::CustomRoots(roots_ref) = trust_registration.selector() else {
        unreachable!("custom registration derives a custom selector");
    };
    let roots_ref = roots_ref.clone();

    let network = ManagedNetworkPolicy::new(
        generation,
        vec![AddressGrant::Class(NetworkAddressClass::Loopback)],
        Vec::new(),
        Vec::new(),
    )
    .expect("loopback grant is valid");
    let network_ref = ManagedNetworkPolicyRef::new(
        identity.clone(),
        StableId::new("smoke-network").expect("stable identifier"),
        1,
        network.binding(),
    )
    .expect("network reference is valid");

    let plan = forwarding_plan(
        identity.clone(),
        generation,
        request_binding,
        port,
        roots_ref,
        network_ref.clone(),
        credential.clone(),
        connect_timeout_millis,
    );
    let plan_binding = plan.binding();
    let program_plan = Arc::new(plan.clone());
    let descriptor = CredentialDescriptor::new(
        credential.clone(),
        CredentialPurpose::Bearer,
        http_access_types::CredentialTransportRequirement::TlsRequired,
        CredentialProfile::HostEnforcer,
        CredentialLimits::new(SECRET.len(), SECRET.len()).expect("credential limits are valid"),
    )
    .expect("credential descriptor matches the mutation");
    let buffers: Arc<dyn CredentialBufferContext> = Arc::new(BufferAuthority);
    let preparation = CredentialProgram::prepare(
        CredentialRequestSession::new(program_plan, CredentialProfile::HostEnforcer),
        vec![descriptor],
        buffers,
    )
    .expect("credential program prepares");
    let credential_peak = preparation.projection().simultaneous_peak_bytes();
    let program = preparation
        .admit(credential_peak)
        .expect("credential program admits");

    let handle_id = StableId::new("smoke-handle").expect("stable identifier");
    let deployment = StableId::new("smoke-deployment").expect("stable identifier");
    let workload = StableId::new("smoke-workload").expect("stable identifier");
    let enforcer = StableId::new("smoke-enforcer").expect("stable identifier");
    let nonce = [7; 32];
    let expires = unix_millis() + 60_000;
    let release_binding = ReleaseHandleBinding::compute(ReleaseHandleBindingInput {
        request_binding,
        plan_binding,
        deployment_id: &deployment,
        workload_id: &workload,
        trusted_enforcer_id: &enforcer,
        policy_generation: generation,
        credential_id: &credential_id,
        material_version: 1,
        handle_id: &handle_id,
        handle_version: 1,
        origin: plan.origin(),
        route: plan.route(),
        origin_security: plan.origin_security(),
        nonce,
        expires_at_unix_ms: expires,
    })
    .expect("release handle binding computes");

    let snapshot = SnapshotLease::new(SnapshotLeaseInput {
        identity: identity.clone(),
        generation,
        sensitive_headers: Vec::new(),
        registries: SnapshotRegistries::new(&identity, &[credential], &[], &[])
            .expect("credential registry is valid"),
        managed_network_policies: vec![
            ManagedNetworkPolicyRegistration::new(network_ref, network)
                .expect("network registration binding matches"),
        ],
        tls_trust: vec![trust_registration],
        resource_limits: RuntimeResourceLimits::new(1 << 20, 1 << 20, 1 << 20)
            .expect("resource limits are positive"),
        templates: vec![ManagedPlanTemplate::new(
            StableId::new("smoke-template").expect("stable identifier"),
            plan,
        )],
        handles: vec![
            ManagedHandleRegistration::new(handle_id.clone(), 1, credential_id, 1)
                .expect("handle registration is valid"),
        ],
    })
    .expect("managed snapshot is valid");
    let context = ManagedValidationContext::new(deployment, workload, enforcer, nonce, 120_000)
        .expect("validation context is bounded");
    let wire = format!(
        concat!(
            r#"{{"schema_version":1,"decision":{{"kind":"forward","request_binding":"{}","plan_binding":"{}","plan_template_id":"smoke-template","deployment_id":"smoke-deployment","workload_id":"smoke-workload","trusted_enforcer_id":"smoke-enforcer","policy_generation":1,"nonce":"{}","expires_at_unix_ms":{},"credential_handles":[{{"credential_id":"smoke-credential","material_version":1,"release_handle_id":"smoke-handle","handle_version":1,"release_handle_binding":"{}"}}]}}}}"#
        ),
        request_binding.to_wire(),
        plan_binding.to_wire(),
        "07".repeat(32),
        expires,
        release_binding.to_wire(),
    );
    let decision_wire = wire.into_bytes();
    let decision = ManagedWireDecision::decode_json(&decision_wire).expect("wire decision parses");

    TestState {
        request,
        snapshot,
        context,
        decision,
        decision_wire,
        program,
    }
}

#[allow(clippy::too_many_arguments)]
fn forwarding_plan(
    identity: SnapshotIdentity,
    generation: PolicyGeneration,
    request_binding: http_access_types::RequestBinding,
    port: u16,
    roots: TlsRootsRef,
    network: ManagedNetworkPolicyRef,
    credential: CredentialRef,
    connect_timeout_millis: u64,
) -> ForwardingPlan {
    let origin = origin_url(port);
    let limits = BodyLimits::new(1024, 1024, 2, 2, 512, 0, 0).expect("body limits are valid");
    ForwardingPlan::new(ForwardingPlanInput {
        snapshot_identity: identity,
        request_binding,
        origin: origin.clone(),
        origin_protocol: HttpProtocol::Http1,
        route: Route::direct_origin(),
        origin_security: TransportSecurity::Tls(ClientTlsIntent::new(
            origin.authority().host().clone(),
            TlsTrust::CustomRoots(roots),
        )),
        managed_network_policy: Some(network),
        timeouts: StageTimeouts::new(connect_timeout_millis, 5_000, 5_000, 5_000)
            .expect("stage timeouts are valid"),
        request_body: RequestBodyPolicy::new(
            BodyRepresentation::PreservedContentCoded,
            limits,
            TrailerPolicy::Deny,
        )
        .expect("request policy is valid"),
        response: http_access_types::ResponsePolicy::new(
            limits,
            5_000,
            RedirectPolicy::ReturnToCaller,
        )
        .expect("response policy is valid"),
        request_mutation_batches: Vec::new(),
        response_mutation_batches: Vec::new(),
        redaction: None,
        capture: None,
        upgrade: UpgradePolicy::Deny,
        provenance: DecisionProvenance::new(
            generation,
            EffectivePolicy::Default,
            DecisionReason::new(DecisionReasonCategory::Policy, 1),
            None,
        ),
        credential_mutations: vec![CredentialMutation::bearer(
            credential,
            http_access_types::CredentialTransportRequirement::TlsRequired,
        )],
    })
    .expect("managed forwarding plan is valid")
}

fn origin_url(port: u16) -> CanonicalUrl {
    let host = CanonicalHost::new("127.0.0.1").expect("canonical IPv4 host");
    let authority =
        CanonicalAuthority::new(HttpScheme::Https, host, port).expect("canonical authority");
    CanonicalUrl::new(HttpScheme::Https, authority, "/smoke", None).expect("canonical origin URL")
}

fn request(port: u16, clock: Arc<SystemClock>) -> RuntimeRequest {
    request_with_lifetime(port, clock, 10_000)
}

fn request_with_lifetime(
    port: u16,
    clock: Arc<SystemClock>,
    lifetime_millis: u64,
) -> RuntimeRequest {
    let deadline = clock.monotonic_millis() + lifetime_millis;
    let facts = http_access_types::InterceptedRequestFacts::new(
        IngressMode::ExplicitHttps,
        HttpVersion::Http11,
        HttpMethod::new("GET").expect("HTTP method is valid"),
        origin_url(port),
        Vec::new(),
        BodyMetadata::new(BodyFraming::None),
        None,
    )
    .expect("request facts are valid");
    let headers = PolicyHeaderFacts::new(Vec::new(), Vec::new()).expect("headers are partitioned");
    let body = RuntimeBody::from_chunks(
        Vec::new(),
        BodyBounds::new(1024, 1024, 512, 0, 0, 5_000).expect("body bounds are valid"),
        clock,
        BodyBudget::new(
            4096,
            test_body_storage_accounting(),
            BodyRetention::Replayable,
        )
        .expect("body budget is positive"),
        deadline,
    )
    .expect("request body is valid");
    RuntimeRequest::new(
        facts,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        headers,
        BodyRepresentation::PreservedContentCoded,
        body,
        deadline,
        Arc::new(access_identity::IdentityContext::Disabled),
        None,
        http_access_runtime::HttpIdentityProvenance::default(),
    )
    .expect("runtime request is valid")
}

fn unix_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("wall clock is after the Unix epoch")
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn lease_grant() -> ManagedStreamLeaseGrant {
    ManagedStreamLeaseGrant::new(
        StableId::new("smoke-lease").expect("stable identifier"),
        1,
        1,
        unix_millis() + 30_000,
        30_000,
        1_000,
        100,
    )
    .expect("lease grant is valid")
}

fn expiring_lease_grant() -> ManagedStreamLeaseGrant {
    ManagedStreamLeaseGrant::new(
        StableId::new("expiring-smoke-lease").expect("stable identifier"),
        1,
        1,
        unix_millis() + 30_000,
        180,
        25,
        20,
    )
    .expect("expiring lease grant is valid")
}

async fn accept_origin_tls(
    listener: TcpListener,
) -> tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    let (stream, _) = listener.accept().await.expect("origin accepts one request");
    let certificate = CertificateDer::from(
        base64::engine::general_purpose::STANDARD
            .decode(SERVER_CERT_DER_BASE64)
            .expect("fixed certificate is valid base64"),
    );
    let key = PrivatePkcs8KeyDer::from(
        base64::engine::general_purpose::STANDARD
            .decode(SERVER_KEY_DER_BASE64)
            .expect("fixed key is valid base64"),
    );
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key.into())
        .expect("certificate and key match");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(config))
        .accept(stream)
        .await
        .expect("managed client authenticates the origin")
}

async fn run_origin(listener: TcpListener, order: Arc<SessionOrder>) {
    let mut tls = accept_origin_tls(listener).await;
    let mut request = Vec::new();
    loop {
        let mut bytes = [0; 512];
        let count = tls.read(&mut bytes).await.expect("origin reads request");
        assert_ne!(count, 0, "request head ended prematurely");
        assert!(
            order.lease_claimed.load(Ordering::Acquire),
            "lease claim must precede the first HTTP request byte"
        );
        request.extend_from_slice(&bytes[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        assert!(request.len() <= 8 * 1024, "request head is bounded");
    }
    let head = String::from_utf8(request).expect("HTTP request head is ASCII");
    assert!(head.starts_with("GET /smoke HTTP/1.1\r\n"));
    assert!(head.contains("\r\nauthorization: Bearer smoke-secret\r\n"));
    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
        .await
        .expect("origin writes response");
    tls.shutdown().await.expect("origin closes TLS stream");
    order.peer_eof.store(true, Ordering::Release);
}

async fn run_origin_until_eof_without_request(listener: TcpListener, order: Arc<SessionOrder>) {
    let mut tls = accept_origin_tls(listener).await;
    let mut byte = [0; 1];
    match tls.read(&mut byte).await {
        Ok(0) => {}
        Err(error) if is_peer_closure(&error) => {}
        Ok(_) => panic!("credential failure must precede the first HTTP byte"),
        Err(error) => panic!("origin failed while observing managed session closure: {error}"),
    }
    order.peer_eof.store(true, Ordering::Release);
}

async fn run_origin_until_lease_closes(listener: TcpListener, order: Arc<SessionOrder>) {
    let mut tls = accept_origin_tls(listener).await;
    let mut request = Vec::new();
    loop {
        let mut bytes = [0; 512];
        let count = tls.read(&mut bytes).await.expect("origin reads request");
        assert_ne!(count, 0, "request head ended prematurely");
        request.extend_from_slice(&bytes[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    assert!(order.lease_claimed.load(Ordering::Acquire));
    let mut byte = [0; 1];
    match tls.read(&mut byte).await {
        Ok(0) => {}
        Err(error) if is_peer_closure(&error) => {}
        Ok(_) => panic!("lease-revoked session wrote unexpected origin bytes"),
        Err(error) => panic!("origin failed while observing lease revocation closure: {error}"),
    }
    order.peer_eof.store(true, Ordering::Release);
}

fn is_peer_closure(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
    )
}

async fn consume_response(response: ForwardingResponse) -> Vec<u8> {
    assert_eq!(response.head().status(), 200);
    let (_, mut body) = response.into_parts().expect("expected ordinary response");
    let mut delivered = Vec::new();
    while let Some(chunk) = poll_fn(|context| body.poll_data(context))
        .await
        .expect("response body is valid")
    {
        delivered.extend_from_slice(chunk.as_bytes());
    }
    let trailers = poll_fn(|context| body.poll_trailers(context))
        .await
        .expect("response trailers complete");
    assert!(trailers.is_none());
    delivered
}

async fn assert_invalid_renewal_terminal_code() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let origin_closes = Arc::new(AtomicUsize::new(0));
    let close_counter = Arc::clone(&origin_closes);
    let origin_order = Arc::clone(&order);
    let origin = tokio::spawn(async move {
        run_origin_until_lease_closes(listener, origin_order).await;
        close_counter.fetch_add(1, Ordering::SeqCst);
    });
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: true,
    });
    let renewals = Arc::new(AtomicUsize::new(0));
    let services = ManagedForwardingServices::new(
        StableId::new("invalid-renewal-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: false,
        }),
        expiring_lease_grant(),
        Arc::new(InvalidRenewalAuthority {
            order: Arc::clone(&order),
            renewals: Arc::clone(&renewals),
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("an invalid renewal must terminate the managed stream"),
            Err(error) => error,
        };
    assert_eq!(error, http_access_runtime::ForwardingError::Http);
    origin
        .await
        .expect("origin observes one invalid-renewal close");
    assert_eq!(origin_closes.load(Ordering::SeqCst), 1);
    assert_eq!(renewals.load(Ordering::SeqCst), 1);
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Expired, 4),
        }]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn allow_uses_real_managed_session_and_releases_for_rebind() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let mut origin = tokio::spawn(run_origin(listener, Arc::clone(&order)));
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: true,
    });
    let services = ManagedForwardingServices::new(
        StableId::new("smoke-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: false,
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::clone(&order),
            claim_delay: Duration::ZERO,
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );
    let outcome =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(outcome) => outcome,
            Err(error) => {
                let origin_result = tokio::time::timeout(Duration::from_secs(1), &mut origin).await;
                panic!("managed forwarding failed: {error:?}; origin result: {origin_result:?}");
            }
        };
    assert_eq!(consume_response(outcome).await, b"ok");
    origin.await.expect("origin task completes");
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Completed]
    );

    let rebound = TcpListener::bind(address)
        .await
        .expect("managed session releases the origin address");
    drop(rebound);
}

#[tokio::test(flavor = "current_thread")]
async fn managed_authority_latency_does_not_age_http_handshake_timeout() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let mut origin = tokio::spawn(run_origin(listener, Arc::clone(&order)));
    let clock = Arc::new(SystemClock::new());
    let state = positive_state_with_connect_timeout(address.port(), Arc::clone(&clock), 500);
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: true,
    });
    let services = ManagedForwardingServices::new(
        StableId::new("latency-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::from_millis(350),
            fail: false,
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::clone(&order),
            claim_delay: Duration::from_millis(350),
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let outcome =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(outcome) => outcome,
            Err(error) => {
                let origin_result = tokio::time::timeout(Duration::from_secs(1), &mut origin).await;
                panic!("managed forwarding failed: {error:?}; origin result: {origin_result:?}");
            }
        };
    assert_eq!(consume_response(outcome).await, b"ok");
    origin.await.expect("origin task completes");
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Completed]
    );

    let rebound = TcpListener::bind(address)
        .await
        .expect("managed session releases the origin address");
    drop(rebound);
}

#[tokio::test(flavor = "current_thread")]
async fn managed_cancellation_commits_cancelled_without_origin_write() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: false,
    });
    let services = ManagedForwardingServices::new(
        StableId::new("cancel-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: false,
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order,
            claim_delay: Duration::ZERO,
        }),
    );
    let cancellation = ForwardingCancellation::new();
    cancellation.cancel();
    let resources = ManagedForwardingResources::new(None, state.snapshot, cancellation, None, None);

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("cancelled managed forwarding must fail"),
            Err(error) => error,
        };
    assert_eq!(error, http_access_runtime::ForwardingError::Cancelled);
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Cancelled {
            reason: DecisionReason::new(DecisionReasonCategory::Transport, 2),
        }]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "cancelled execution must not reach the origin"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_absolute_deadline_commits_failed_without_origin_write() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let clock = Arc::new(SystemClock::new());
    let state = positive_state_with_timeouts(address.port(), Arc::clone(&clock), 5_000, 50);
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: false,
    });
    let services = ManagedForwardingServices::new(
        StableId::new("deadline-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(DelayedAdmission(Duration::from_millis(100))),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: false,
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order,
            claim_delay: Duration::ZERO,
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("expired managed forwarding must fail"),
            Err(error) => error,
        };
    assert!(matches!(
        error,
        http_access_runtime::ForwardingError::Timeout {
            cause: http_access_runtime::HttpTerminalCause::RequestTimeout,
            ..
        }
    ));
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Transport, 1),
        }]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "expired execution must not reach the origin"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_redemption_failure_closes_origin_before_failed_terminal() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let origin = tokio::spawn(run_origin_until_eof_without_request(
        listener,
        Arc::clone(&order),
    ));
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: true,
    });
    let services = ManagedForwardingServices::new(
        StableId::new("redemption-failure-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: true,
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::clone(&order),
            claim_delay: Duration::ZERO,
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("redemption failure must stop forwarding"),
            Err(error) => error,
        };
    assert!(matches!(
        error,
        http_access_runtime::ForwardingError::Timeout {
            cause: http_access_runtime::HttpTerminalCause::RequestTimeout,
            ..
        }
    ));
    origin.await.expect("origin observes exact session closure");
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Transport, 1),
        }]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_lease_revocation_closes_origin_before_failed_terminal() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let origin = tokio::spawn(run_origin_until_lease_closes(listener, Arc::clone(&order)));
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: true,
    });
    let services = ManagedForwardingServices::new(
        StableId::new("lease-revocation-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: false,
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::clone(&order),
            claim_delay: Duration::ZERO,
        }),
    );
    let local_responses = Arc::new(Mutex::new(Vec::new()));
    let resources = ManagedForwardingResources::new(
        Some(Box::new(LocalFailureObservation {
            responses: Arc::clone(&local_responses),
        })),
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("lease revocation must terminate the managed stream"),
            Err(error) => error,
        };
    assert_eq!(error, http_access_runtime::ForwardingError::Http);
    assert_eq!(
        *local_responses
            .lock()
            .expect("local response recorder is healthy"),
        [RecordedLocalResponse {
            status: 502,
            body: "upstream failed\n",
        }]
    );
    origin.await.expect("origin observes exact session closure");
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Expired, 3),
        }]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_started_audit_failure_precedes_resolution_and_redemption() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(FailingStartedAudit {
        calls: AtomicUsize::new(0),
    });
    let admission_calls = Arc::new(AtomicUsize::new(0));
    let redemption_calls = Arc::new(AtomicUsize::new(0));
    let services = ManagedForwardingServices::new(
        StableId::new("started-audit-failure-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(CountingAdmission {
            calls: Arc::clone(&admission_calls),
        }),
        expiry,
        Arc::new(CountingRedeemer {
            calls: Arc::clone(&redemption_calls),
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::new(SessionOrder::default()),
            claim_delay: Duration::ZERO,
        }),
    );
    let local_responses = Arc::new(Mutex::new(Vec::new()));
    let resources = ManagedForwardingResources::new(
        Some(Box::new(LocalFailureObservation {
            responses: Arc::clone(&local_responses),
        })),
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("failed started audit must stop managed forwarding"),
            Err(error) => error,
        };
    assert_eq!(error, http_access_runtime::ForwardingError::Http);
    assert_eq!(
        *local_responses
            .lock()
            .expect("local response recorder is healthy"),
        [RecordedLocalResponse {
            status: 502,
            body: "upstream failed\n",
        }]
    );
    assert_eq!(audit.calls.load(Ordering::SeqCst), 1);
    assert_eq!(admission_calls.load(Ordering::SeqCst), 0);
    assert_eq!(redemption_calls.load(Ordering::SeqCst), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "started audit failure must precede private resolution and origin connect"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_durable_audit_ledger_reconciles_ambiguous_rows() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let ledger = Arc::new(DurableFakeLedger::insert_then_error());
    let admission_calls = Arc::new(AtomicUsize::new(0));
    let redemption_calls = Arc::new(AtomicUsize::new(0));
    let services = ManagedForwardingServices::new(
        StableId::new("ambiguous-started-event").expect("stable identifier"),
        ledger.clone(),
        Arc::new(CountingAdmission {
            calls: Arc::clone(&admission_calls),
        }),
        expiry,
        Arc::new(CountingRedeemer {
            calls: Arc::clone(&redemption_calls),
        }),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::new(SessionOrder::default()),
            claim_delay: Duration::ZERO,
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("insert-then-error started audit must fail closed"),
            Err(error) => error,
        };
    assert_eq!(error, http_access_runtime::ForwardingError::Http);
    assert_eq!(admission_calls.load(Ordering::SeqCst), 0);
    assert_eq!(redemption_calls.load(Ordering::SeqCst), 0);
    let pending = ledger.only_pending();
    let recovered = TerminalAuditResult::Cancelled {
        reason: DecisionReason::new(DecisionReasonCategory::Audit, 2),
    };
    assert_eq!(
        ledger
            .reconcile_terminal(pending, recovered)
            .await
            .expect("pending row reconciles"),
        TerminalAuditReconciliation::Committed
    );
    assert_eq!(ledger.terminalizations.load(Ordering::SeqCst), 1);
    assert_eq!(
        ledger
            .reconcile_terminal(pending, recovered)
            .await
            .expect("identical reconciliation is idempotent"),
        TerminalAuditReconciliation::AlreadyCommitted
    );
    assert_eq!(ledger.terminalizations.load(Ordering::SeqCst), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "ambiguous started audit must not reach the origin"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_reused_handle_is_rejected_after_tls_before_origin_write() {
    let first_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = first_listener
        .local_addr()
        .expect("listener address is available");
    let first_order = Arc::new(SessionOrder::default());
    let first_origin = tokio::spawn(run_origin(first_listener, Arc::clone(&first_order)));
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let second_snapshot = state.snapshot.clone();
    let second_request = request(address.port(), Arc::clone(&clock));
    assert_eq!(
        state.request.binding(),
        second_request.binding(),
        "the replay keeps the exact request binding"
    );
    let second_decision = ManagedWireDecision::decode_json(&state.decision_wire)
        .expect("the exact managed decision decodes twice");
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(first_plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("first managed decision validates") else {
        panic!("positive decision was denied")
    };
    let second_context = ManagedValidationContext::new(
        StableId::new("smoke-deployment").expect("stable identifier"),
        StableId::new("smoke-workload").expect("stable identifier"),
        StableId::new("smoke-enforcer").expect("stable identifier"),
        [7; 32],
        120_000,
    )
    .expect("validation context is bounded");
    let ManagedDecision::Forward(second_plan) = HostEnforcer::validate(
        second_decision,
        &second_request,
        &second_snapshot,
        &second_context,
        expiry.as_ref(),
    )
    .expect("second otherwise valid managed decision validates") else {
        panic!("positive replay decision was denied")
    };
    let redeemer = Arc::new(OneUseRedeemer {
        program: Mutex::new(Some(state.program)),
        expected_endpoint: address,
        consumed: Mutex::new(None),
        calls: AtomicUsize::new(0),
    });
    let first_audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&first_order),
        require_peer_eof: true,
    });
    let first_services = ManagedForwardingServices::new(
        StableId::new("replay-first-event").expect("stable identifier"),
        first_audit.clone(),
        Arc::new(Admission),
        Arc::clone(&expiry),
        redeemer.clone(),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::clone(&first_order),
            claim_delay: Duration::ZERO,
        }),
    );
    let first_resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );
    let first_response = ManagedForwardingExecutor::execute(
        first_plan,
        state.request,
        first_services,
        first_resources,
    )
    .await
    .expect("the first handle use succeeds");
    assert_eq!(consume_response(first_response).await, b"ok");
    first_origin.await.expect("first origin request completes");
    assert_eq!(first_audit.terminal.load(Ordering::SeqCst), 1);

    let second_listener = TcpListener::bind(address)
        .await
        .expect("the origin address rebinds for exact replay");
    let second_order = Arc::new(SessionOrder::default());
    let second_origin = tokio::spawn(run_origin_until_eof_without_request(
        second_listener,
        Arc::clone(&second_order),
    ));
    let second_audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&second_order),
        require_peer_eof: true,
    });
    let second_services = ManagedForwardingServices::new(
        StableId::new("replay-second-event").expect("stable identifier"),
        second_audit.clone(),
        Arc::new(Admission),
        expiry,
        redeemer.clone(),
        lease_grant(),
        Arc::new(LeaseAuthority {
            order: Arc::clone(&second_order),
            claim_delay: Duration::ZERO,
        }),
    );
    let second_resources = ManagedForwardingResources::new(
        None,
        second_snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );
    let error = match ManagedForwardingExecutor::execute(
        second_plan,
        second_request,
        second_services,
        second_resources,
    )
    .await
    {
        Ok(_) => panic!("the exact reused handle must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        http_access_runtime::ForwardingError::Timeout {
            cause: http_access_runtime::HttpTerminalCause::RequestTimeout,
            ..
        }
    ));
    second_origin
        .await
        .expect("second TLS session closes before HTTP origin write");
    assert_eq!(redeemer.calls.load(Ordering::SeqCst), 2);
    assert_eq!(second_audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(second_audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *second_audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Transport, 1),
        }]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn managed_absolute_lease_expiry_closes_origin_once() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let order = Arc::new(SessionOrder::default());
    let origin_closes = Arc::new(AtomicUsize::new(0));
    let close_counter = Arc::clone(&origin_closes);
    let origin_order = Arc::clone(&order);
    let origin = tokio::spawn(async move {
        run_origin_until_lease_closes(listener, origin_order).await;
        close_counter.fetch_add(1, Ordering::SeqCst);
    });
    let clock = Arc::new(SystemClock::new());
    let state = positive_state(address.port(), Arc::clone(&clock));
    let expiry: Arc<dyn ManagedExpiryAuthority> = Arc::new(Expiry);
    let ManagedDecision::Forward(plan) = HostEnforcer::validate(
        state.decision,
        &state.request,
        &state.snapshot,
        &state.context,
        expiry.as_ref(),
    )
    .expect("managed decision validates") else {
        panic!("positive decision was denied")
    };
    let audit = Arc::new(AuditCounts {
        started: AtomicUsize::new(0),
        terminal: AtomicUsize::new(0),
        terminal_results: Mutex::new(Vec::new()),
        order: Arc::clone(&order),
        require_peer_eof: true,
    });
    let initial_lease = expiring_lease_grant();
    let renewals = Arc::new(AtomicUsize::new(0));
    let claim_millis = Arc::new(AtomicU64::new(u64::MAX));
    let services = ManagedForwardingServices::new(
        StableId::new("absolute-lease-expiry-event").expect("stable identifier"),
        audit.clone(),
        Arc::new(Admission),
        expiry,
        Arc::new(Redeemer {
            program: Mutex::new(Some(state.program)),
            expected_endpoint: address,
            delay: Duration::ZERO,
            fail: false,
        }),
        initial_lease,
        Arc::new(SlidingRenewalAuthority {
            order: Arc::clone(&order),
            renewals: Arc::clone(&renewals),
            claim_millis: Arc::clone(&claim_millis),
            clock: Arc::clone(&clock),
        }),
    );
    let resources = ManagedForwardingResources::new(
        None,
        state.snapshot,
        ForwardingCancellation::new(),
        None,
        None,
    );

    let error =
        match ManagedForwardingExecutor::execute(plan, state.request, services, resources).await {
            Ok(_) => panic!("the immutable lease cap must terminate the managed stream"),
            Err(error) => error,
        };
    assert_eq!(error, http_access_runtime::ForwardingError::Http);
    origin
        .await
        .expect("origin observes one lease-expiry close");
    assert_eq!(origin_closes.load(Ordering::SeqCst), 1);
    assert!(
        renewals.load(Ordering::SeqCst) >= 2,
        "revision-increasing renewals must attempt to slide the deadline"
    );
    let elapsed_from_claim = clock
        .monotonic_millis()
        .saturating_sub(claim_millis.load(Ordering::Acquire));
    assert!(
        (170..=800).contains(&elapsed_from_claim),
        "the stream closes at the original 180ms monotonic cap: {elapsed_from_claim}ms"
    );
    assert_eq!(audit.started.load(Ordering::SeqCst), 1);
    assert_eq!(audit.terminal.load(Ordering::SeqCst), 1);
    assert_eq!(
        *audit
            .terminal_results
            .lock()
            .expect("terminal result lock is healthy"),
        vec![TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Expired, 2),
        }]
    );
    assert_invalid_renewal_terminal_code().await;
}

#[tokio::test(flavor = "current_thread")]
async fn deny_never_accepts_origin_and_rebinds() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener binds");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    let clock = Arc::new(SystemClock::new());
    let request = request(address.port(), clock);
    let identity = SnapshotIdentity::new();
    let generation = PolicyGeneration::new(1).expect("generation is nonzero");
    let snapshot = SnapshotLease::new(SnapshotLeaseInput {
        identity: identity.clone(),
        generation,
        sensitive_headers: Vec::new(),
        registries: SnapshotRegistries::empty(&identity),
        managed_network_policies: Vec::new(),
        tls_trust: Vec::new(),
        resource_limits: RuntimeResourceLimits::new(1, 1, 0).expect("resource limits are positive"),
        templates: Vec::new(),
        handles: Vec::new(),
    })
    .expect("empty snapshot is valid");
    let context = ManagedValidationContext::new(
        StableId::new("smoke-deployment").expect("stable identifier"),
        StableId::new("smoke-workload").expect("stable identifier"),
        StableId::new("smoke-enforcer").expect("stable identifier"),
        [7; 32],
        1_000,
    )
    .expect("validation context is valid");
    let wire = br#"{"schema_version":1,"decision":{"kind":"deny","reason":{"category":"policy","code":2},"provenance":{"policy_generation":1,"effective_policy":{"kind":"default"},"reason":{"category":"policy","code":2}}}}"#;
    let decision = ManagedWireDecision::decode_json(wire).expect("deny decision parses");
    assert!(matches!(
        HostEnforcer::validate(decision, &request, &snapshot, &context, &Expiry)
            .expect("deny decision validates"),
        ManagedDecision::Deny { .. }
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "deny must not reach the origin listener"
    );
    drop(listener);
    let rebound = TcpListener::bind(address)
        .await
        .expect("denied listener address immediately rebinds");
    drop(rebound);
}
