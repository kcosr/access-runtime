#![cfg(unix)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use access_async_contracts::BoxAccessFuture;
use access_flow::{
    AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput, AccessFlowAdmissionOutcome,
    AccessFlowAllowedPresentations, AccessFlowDestination, AccessFlowIngressOrigin,
    EstablishedAccessFlowChannel, write_access_flow_preface,
};
use access_identity::{
    AdmittedIdentity, AuthenticatedIdentity, IdentityContext, IdentityPresentation, PrincipalRef,
    SensitiveBearer,
};
use access_tls_trust::{
    TlsClientTrustMode, TlsTrustGeneration, prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use credential_core::{
    BoxCredentialFuture, CredentialAllocationClass, CredentialBatchReservation,
    CredentialBufferContext, CredentialBufferError, CredentialCancellation, CredentialDescriptor,
    CredentialError, CredentialExactBuffer, CredentialLimits, CredentialProfile, CredentialProgram,
    CredentialPurpose, CredentialRequestSession, CredentialResolutionRequest, CredentialResolver,
    CredentialResourceProjection, ResolvedCredential,
};
use http_access_mitm::{
    GeneratedCertificateAuthority, MitmLimits, MitmTlsAcceptor, PrivateStorageRoot,
};
use http_access_runtime::{
    BodyBounds, BodyBudget, BodyRetention, BodyStorageAccounting, BodyStorageChargeError,
    BoxFuture, Clock, DecisionProvider, ForwardingAdmission, ForwardingCancellation,
    ForwardingCredentials, ForwardingDeliveryCompletion, ForwardingExecutor,
    ForwardingLocalResponse, ForwardingNetworkFacts, ForwardingNetworkGuard, ForwardingObservation,
    ForwardingRequestHead, ForwardingResources, ForwardingResponseHead, ForwardingRetention,
    ForwardingSourceCompletion, ForwardingTerminal, ForwardingTerminalOutcome,
    ForwardingTerminalOwner, Http1ConnectPolicy, HttpAccessConnectionOutcome,
    HttpAccessFlowService, HttpIdentityAdmission, HttpIdentityAdmissionError,
    HttpIdentityAdmissionInput, HttpIdentityAdmissionResult, ListenerConfig,
    ListenerFailureObserver, ListenerIdentityContract, ListenerLimits, ListenerMode,
    ListenerRuntime, ListenerServices, ListenerTlsAcceptors, ListenerTransport,
    LocalAddressProvider, ObservationDelivery, ObservationRecord, OriginalDestinationProvider,
    PreboundListener, PreboundListenerBundle, PreboundListenerEndpoint, PreparedForwardingTarget,
    PreparedStandaloneRequest, ProviderOutcome, RequestPipelineError, RuntimeBody, RuntimeError,
    RuntimeRequest, RuntimeResourceLimits, SnapshotLease, SnapshotLeaseInput, SnapshotRegistries,
    StandaloneDispatch, StandaloneExchange, StandaloneForwarding, StandaloneIngress,
    StandaloneRequestFactory, StandaloneTerminal, StandaloneTrusted, TlsTrustRegistration,
    UpgradeRuntime, UpgradeRuntimeLimits, WireBodyQuotaSubjectKind,
};
use http_access_types::{
    AllowedForwardingRoutes, BodyLimits, BodyRepresentation, ClientTlsIntent, CredentialMutation,
    CredentialRef, DecisionProvenance, DecisionReason, DecisionReasonCategory, EffectivePolicy,
    ForwardingPlan, ForwardingPlanInput, HeaderField, HttpProtocol, HttpProtocolSet, HttpScheme,
    InterceptedRequestFacts, PolicyGeneration, PolicyHeaderFacts, RedirectPolicy,
    RequestBodyPolicy, ResponsePolicy, Route, SnapshotIdentity, StableId, StageTimeouts,
    TlsRootsRef, TlsTrust, TrailerPolicy, TransportSecurity, UpgradePolicy,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as TokioTcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const ROOT_CERT_DER_BASE64: &str = "MIIBmTCCAT+gAwIBAgIUZTY7gd0bsvbLsypREqpuTpyA8U4wCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPU21va2UgVGVzdCBSb290MB4XDTI2MDcxNzA2NDYxMVoXDTM2MDcxNDA2NDYxMVowGjEYMBYGA1UEAwwPU21va2UgVGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEkz3ee9c7otkYj+0LnQyfaXwbIGfB/x6mgCeImhJfCan6lrIVor01M2F2AKdCYQtF+FxVRisBeoEf5KEqGpDE6NjMGEwHQYDVR0OBBYEFOo+9OR2oO+MDd9XuhWhwu8/BWkpMB8GA1UdIwQYMBaAFOo+9OR2oO+MDd9XuhWhwu8/BWkpMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCICIK/3ZXh3kxMRqHJ4L2rfu8Aj68pLiah9NMoESIuI1NAiEAva5ZmrrXv/vKY7PG+ZwH7V9T6cCe8QJI3WhvjRkmoK0=";
const SERVER_CERT_DER_BASE64: &str = "MIIBuTCCAV6gAwIBAgIUUPThSDZARDegxPvzHCH5D0wPudIwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPU21va2UgVGVzdCBSb290MB4XDTI2MDcxNzA2NDYxMVoXDTM2MDcxNDA2NDYxMVowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqiSZ+Ynk6xv7zMJUGPaikTjBO722G7lvalAGMC/b6IPUvLK13V4yr10chC9rnvtZtji95pWtBnOxFVyUfD1+f6OBhzCBhDAPBgNVHREECDAGhwR/AAABMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB0GA1UdDgQWBBQVb4r+74IBIF6/LvzocBQaYdGOFjAfBgNVHSMEGDAWgBTqPvTkdqDvjA3fV7oVocLvPwVpKTAKBggqhkjOPQQDAgNJADBGAiEAl4RzyAwJjJLXjFWsEuh+sdIO+UCvoeOXsz5Ag8Jia34CIQCLfyXwkuwQjbLiIP3EqpK9tU8HB0D5MKjNkVuQ5JFHBA==";
const SERVER_KEY_DER_BASE64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvDJf5mJeN4HNtk0owlEnr4XFMyXqDRrG1g4wJLumk4ShRANCAASqJJn5ieTrG/vMwlQY9qKROME7vbYbuW9qUAYwL9vog9S8srXdXjKvXRyEL2ue+1m2OL3mla0Gc7EVXJR8PX5/";
const SECRET: &[u8] = b"standalone-consumer-secret";
const BODY_LIMIT: u64 = 16 * 1024;

static NEXT_STORAGE: AtomicU64 = AtomicU64::new(1);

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

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone)]
struct SystemClock {
    started: Instant,
}

impl SystemClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
        })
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
                .expect("wall clock follows Unix epoch")
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
        let delay = deadline_millis.saturating_sub(self.monotonic_millis());
        Box::pin(tokio::time::sleep(Duration::from_millis(delay)))
    }
}

#[derive(Default)]
struct ProofState {
    forward_dispatches: AtomicUsize,
    credential_resolutions: AtomicUsize,
    origin_accepts: AtomicUsize,
    terminal: Mutex<Vec<String>>,
    observation: Mutex<Vec<String>>,
    capture: Mutex<Vec<String>>,
    sanitized_log: Mutex<Vec<String>>,
    failure_wire: Mutex<Vec<Vec<u8>>>,
}

impl ProofState {
    fn complete_corpus(&self) -> String {
        [
            lock(&self.observation).join("\n"),
            lock(&self.capture).join("\n"),
            lock(&self.sanitized_log).join("\n"),
            lock(&self.terminal).join("\n"),
        ]
        .join("\n")
    }

    fn assert_secret_absent(&self) {
        let corpus = self.complete_corpus();
        assert!(!corpus.is_empty(), "privacy corpus must be nonempty");
        let raw = String::from_utf8(SECRET.to_vec()).expect("fixture secret is ASCII");
        let base64 = base64::engine::general_purpose::STANDARD.encode(SECRET);
        let base64_unpadded = base64.trim_end_matches('=').to_owned();
        let url_base64_padded = base64::engine::general_purpose::URL_SAFE.encode(SECRET);
        let url_base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SECRET);
        let hex = SECRET
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let upper_hex = hex.to_ascii_uppercase();
        let failure_wire = lock(&self.failure_wire);
        for reversible in [
            raw,
            base64,
            base64_unpadded,
            url_base64_padded,
            url_base64,
            hex,
            upper_hex,
        ] {
            assert!(
                !corpus.contains(&reversible),
                "sanitized corpus retained reversible secret material"
            );
            let reversible_bytes = reversible.as_bytes();
            assert!(
                failure_wire.iter().all(|wire| wire
                    .windows(reversible_bytes.len())
                    .all(|window| window != reversible_bytes)),
                "failure response retained reversible secret material"
            );
        }
    }
}

struct RecordingObservation {
    proof: Arc<ProofState>,
}

impl RecordingObservation {
    fn record(&self, event: String) {
        lock(&self.proof.observation).push(format!("observation:{event}"));
        lock(&self.proof.capture).push(format!("capture:{event}"));
        lock(&self.proof.sanitized_log).push(format!("log:{event}"));
    }
}

impl ForwardingObservation for RecordingObservation {
    fn request_head_preparation_failed(&mut self) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn request_head(
        &mut self,
        _record: ObservationRecord,
        head: &ForwardingRequestHead,
    ) -> ObservationDelivery {
        self.record(format!(
            "request-head method={} version={:?} headers={:?}",
            head.method().as_str(),
            head.version(),
            head.headers()
        ));
        ObservationDelivery::Accepted
    }

    fn request_body(&mut self, _record: ObservationRecord, bytes: &[u8]) -> ObservationDelivery {
        self.record(format!("request-body-bytes={}", bytes.len()));
        ObservationDelivery::Accepted
    }

    fn request_trailers(
        &mut self,
        _record: ObservationRecord,
        field_count: usize,
    ) -> ObservationDelivery {
        self.record(format!("request-trailers={field_count}"));
        ObservationDelivery::Accepted
    }

    fn request_source_complete(&mut self, completion: ForwardingSourceCompletion) {
        self.record(format!(
            "request-source-complete outcome={:?} integrity={:?}",
            completion.outcome(),
            completion.integrity()
        ));
    }

    fn local_response(&mut self, response: &ForwardingLocalResponse) -> ObservationDelivery {
        self.record(format!(
            "local-response status={} body={:?}",
            response.status(),
            response.body()
        ));
        ObservationDelivery::Accepted
    }

    fn response_head(
        &mut self,
        _record: ObservationRecord,
        head: &ForwardingResponseHead,
    ) -> ObservationDelivery {
        self.record(format!(
            "response-head status={} version={:?} headers={:?}",
            head.status(),
            head.version(),
            head.headers()
        ));
        ObservationDelivery::Accepted
    }

    fn response_body(&mut self, _record: ObservationRecord, bytes: &[u8]) -> ObservationDelivery {
        self.record(format!("response-body-bytes={}", bytes.len()));
        ObservationDelivery::Accepted
    }

    fn response_trailers(
        &mut self,
        _record: ObservationRecord,
        trailers: &[HeaderField],
    ) -> ObservationDelivery {
        self.record(format!("response-trailers={}", trailers.len()));
        ObservationDelivery::Accepted
    }

    fn response_source_complete(&mut self, _completion: ForwardingSourceCompletion) {}

    fn delivery_complete(&mut self, _completion: ForwardingDeliveryCompletion) {}
}

struct RecordingTerminal {
    proof: Arc<ProofState>,
}

impl ForwardingTerminal for RecordingTerminal {
    fn finish(
        &mut self,
        outcome: ForwardingTerminalOutcome,
    ) -> BoxFuture<'static, Result<(), RuntimeError>> {
        lock(&self.proof.terminal).push(format!("terminal:{outcome:?}"));
        Box::pin(std::future::ready(Ok(())))
    }

    fn abandon(&mut self) {
        lock(&self.proof.terminal).push("terminal:abandoned".to_owned());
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
        payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        u64::try_from(payload_bytes).map_err(|_| CredentialBufferError::AllocationFailed)
    }

    fn projected_maximum_conversion_bytes(
        &self,
        values: usize,
        payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        values
            .checked_mul(std::mem::size_of::<usize>())
            .and_then(|bytes| bytes.checked_add(payload_bytes))
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(CredentialBufferError::AllocationFailed)
    }

    fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError> {
        Ok(1)
    }

    fn reserve_batch(
        &self,
        _projection: CredentialResourceProjection,
        _composed_process_peak_bytes: u64,
    ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError> {
        Ok(Arc::new(Self))
    }
}

struct SyntheticResolver {
    proof: Arc<ProofState>,
}

impl CredentialResolver for SyntheticResolver {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        _cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        self.proof
            .credential_resolutions
            .fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let mut writer = request.material_writer(SECRET.len())?;
            writer.as_mut_bytes().copy_from_slice(SECRET);
            writer.finish()
        })
    }
}

#[derive(Clone, Copy)]
enum DecisionMode {
    Forward,
    Deny,
}

struct ConsumerFactory {
    mode: DecisionMode,
    clock: Arc<SystemClock>,
    identity: SnapshotIdentity,
    snapshot: SnapshotLease,
    network: Arc<ForwardingNetworkGuard>,
    executor: Arc<ForwardingExecutor>,
    credential: Option<CredentialRef>,
    roots: Option<TlsRootsRef>,
    proof: Arc<ProofState>,
}

struct UnavailableBearerAdmission;

impl HttpIdentityAdmission for UnavailableBearerAdmission {
    fn connection_authentication_capacity(
        &self,
    ) -> http_access_runtime::HttpConnectionAuthenticationCapacity {
        http_access_runtime::HttpConnectionAuthenticationCapacity::new(1).unwrap()
    }

    fn admit<'a>(
        &'a self,
        _input: HttpIdentityAdmissionInput<'a>,
    ) -> BoxFuture<'a, Result<HttpIdentityAdmissionResult, HttpIdentityAdmissionError>> {
        Box::pin(std::future::ready(Err(
            HttpIdentityAdmissionError::Unavailable,
        )))
    }
}

impl StandaloneRequestFactory for ConsumerFactory {
    fn prepare(
        &self,
        ingress: StandaloneIngress,
    ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
        Box::pin(async move {
            let (
                facts,
                projection,
                _,
                identity,
                identity_provenance,
                execution_context,
                body,
                private_fields,
            ) = ingress.into_parts();
            assert!(
                projection.peer_is_local(),
                "loopback client must classify local"
            );
            let policy_peer_ip = projection
                .policy_peer_ip()
                .expect("ordinary TCP ingress has a policy peer");
            assert_eq!(policy_peer_ip, projection.client().ip());
            assert_eq!(identity.as_ref(), &IdentityContext::Disabled);
            let request_binding_peer_ip =
                projection.checked_request_binding_peer_ip(identity.as_ref())?;
            assert!(private_fields.iter().all(|field| {
                !matches!(
                    field.name().as_str(),
                    "authorization" | "proxy-authorization"
                )
            }));
            let preflight = self
                .network
                .preflight(
                    facts.url(),
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &Route::direct_origin(),
                )
                .map_err(|_| RuntimeError::InvalidInput)?;
            let deadline = self.clock.monotonic_millis() + 10_000;
            let body = body.into_runtime_body(
                body_bounds(),
                Arc::clone(&self.clock) as Arc<dyn Clock>,
                BodyBudget::new(
                    64 * 1024,
                    test_body_storage_accounting(),
                    BodyRetention::Replayable,
                )?,
                deadline,
            )?;
            let headers = PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new())
                .map_err(|_| RuntimeError::InvalidInput)?;
            let request = RuntimeRequest::new(
                facts,
                request_binding_peer_ip,
                headers,
                BodyRepresentation::PreservedContentCoded,
                body,
                deadline,
                identity,
                execution_context,
                identity_provenance,
            )?;
            let is_outer_connect = request.facts().method().as_str() == "CONNECT";
            Ok(PreparedStandaloneRequest::new(
                request,
                ConsumerContext {
                    mode: self.mode,
                    is_outer_connect,
                    clock: Arc::clone(&self.clock),
                    identity: self.identity.clone(),
                    snapshot: self.snapshot.clone(),
                    network: Arc::clone(&self.network),
                    executor: Arc::clone(&self.executor),
                    credential: self.credential.clone(),
                    roots: self.roots.clone(),
                    proof: Arc::clone(&self.proof),
                    preflight: Mutex::new(Some(preflight)),
                    target: Mutex::new(None),
                    cancellation: ForwardingCancellation::new(),
                },
            ))
        })
    }
}

struct RemoteAdmission {
    identity: AuthenticatedIdentity,
    retirement: ForwardingCancellation,
}

impl AccessFlowAdmission<()> for RemoteAdmission {
    type Facts = AdmittedIdentity;
    type Error = std::convert::Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, ()>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        Box::pin(std::future::ready(Ok(AccessFlowAdmissionOutcome::new(
            AdmittedIdentity::authenticated(
                self.identity.clone(),
                Arc::new(self.retirement.clone()),
            ),
            input.execution_context.cloned(),
        ))))
    }
}

/// Product-owned facts a dynamic resolver attaches to the identities it mints.
struct RemoteProductFacts {
    label: &'static str,
}

fn remote_product_facts(identity: &IdentityContext) -> Option<&'static str> {
    identity
        .authenticated()?
        .attachment()?
        .downcast_ref::<RemoteProductFacts>()
        .map(|facts| facts.label)
}

struct RemoteDenyFactory {
    clock: Arc<SystemClock>,
    principal: PrincipalRef,
    expected_product_facts: Option<&'static str>,
    request_binding_peer: Arc<Mutex<Option<IpAddr>>>,
}

impl StandaloneRequestFactory for RemoteDenyFactory {
    fn prepare(
        &self,
        ingress: StandaloneIngress,
    ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
        Box::pin(async move {
            let (
                facts,
                projection,
                listener_connect_denied,
                identity,
                identity_provenance,
                execution_context,
                body,
                private_fields,
            ) = ingress.into_parts();
            assert_eq!(
                remote_product_facts(identity.as_ref()),
                self.expected_product_facts
            );
            assert!(!projection.peer_is_local());
            assert_eq!(projection.policy_peer_ip(), None);
            assert_eq!(projection.client(), SocketAddr::from(([0, 0, 0, 0], 0)));
            assert_eq!(
                projection.wire_body_quota_subject().kind(),
                WireBodyQuotaSubjectKind::Principal
            );
            assert_eq!(
                projection.wire_body_quota_subject().as_principal(),
                Some(&self.principal)
            );
            assert!(!listener_connect_denied);
            assert!(private_fields.iter().all(|field| {
                !matches!(
                    field.name().as_str(),
                    "authorization" | "proxy-authorization"
                )
            }));

            let request_binding_peer_ip =
                projection.checked_request_binding_peer_ip(identity.as_ref())?;
            *lock(&self.request_binding_peer) = Some(request_binding_peer_ip);
            let deadline = self.clock.monotonic_millis() + 10_000;
            let body = body.into_runtime_body(
                body_bounds(),
                Arc::clone(&self.clock) as Arc<dyn Clock>,
                BodyBudget::new(
                    64 * 1024,
                    test_body_storage_accounting(),
                    BodyRetention::Replayable,
                )?,
                deadline,
            )?;
            let headers = PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new())
                .map_err(|_| RuntimeError::InvalidInput)?;
            let request = RuntimeRequest::new(
                facts,
                request_binding_peer_ip,
                headers,
                BodyRepresentation::PreservedContentCoded,
                body,
                deadline,
                identity,
                execution_context,
                identity_provenance,
            )?;
            Ok(PreparedStandaloneRequest::new(
                request,
                RemoteDenyContext {
                    clock: Arc::clone(&self.clock),
                    expected_product_facts: self.expected_product_facts,
                },
            ))
        })
    }
}

struct RemoteDenyContext {
    clock: Arc<SystemClock>,
    expected_product_facts: Option<&'static str>,
}

impl DecisionProvider for RemoteDenyContext {
    fn decide<'a>(
        &'a self,
        _facts: &'a InterceptedRequestFacts,
        request: RuntimeRequest,
    ) -> BoxFuture<'a, ProviderOutcome> {
        // Rule evaluation reads the product facts from the admitted identity.
        assert_eq!(
            remote_product_facts(request.identity()),
            self.expected_product_facts
        );
        Box::pin(std::future::ready(ProviderOutcome::Respond(
            local_response(&request, Arc::clone(&self.clock), 403, b"denied".to_vec()),
        )))
    }
}

impl StandaloneDispatch for RemoteDenyContext {
    type Output = StandaloneTerminal;

    fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
        Box::pin(async move { panic!("valid remote request failed closed: {error:?}") })
    }

    fn respond(
        &self,
        response: http_access_runtime::RuntimeResponse,
    ) -> BoxFuture<'_, Self::Output> {
        Box::pin(std::future::ready(StandaloneTerminal::Local {
            response: Box::new(response),
            close_connection: true,
        }))
    }

    fn synthesize(
        &self,
        response: http_access_runtime::HttpUnitSyntheticResponse,
    ) -> BoxFuture<'_, Self::Output> {
        let (response, connection) = response.into_parts();
        Box::pin(std::future::ready(StandaloneTerminal::Local {
            response: Box::new(response),
            close_connection: matches!(
                connection,
                http_access_runtime::HttpUnitConnectionDisposition::Close
            ),
        }))
    }

    fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
        Box::pin(async { panic!("remote deny response must not forward") })
    }
}

struct ConsumerContext {
    mode: DecisionMode,
    is_outer_connect: bool,
    clock: Arc<SystemClock>,
    identity: SnapshotIdentity,
    snapshot: SnapshotLease,
    network: Arc<ForwardingNetworkGuard>,
    executor: Arc<ForwardingExecutor>,
    credential: Option<CredentialRef>,
    roots: Option<TlsRootsRef>,
    proof: Arc<ProofState>,
    preflight: Mutex<Option<http_access_runtime::ForwardingTargetPreflight>>,
    target: Mutex<Option<PreparedForwardingTarget>>,
    cancellation: ForwardingCancellation,
}

impl DecisionProvider for ConsumerContext {
    fn decide<'a>(
        &'a self,
        _facts: &'a InterceptedRequestFacts,
        request: RuntimeRequest,
    ) -> BoxFuture<'a, ProviderOutcome> {
        Box::pin(async move {
            if self.is_outer_connect {
                return ProviderOutcome::Respond(
                    local_response(&request, Arc::clone(&self.clock), 200, Vec::new())
                        .with_resource_admission_request(
                            http_access_runtime::SharedResourceAdmissionRequestContext::new(
                                "consumer-connect",
                                EffectivePolicy::Default,
                            )
                            .expect("consumer CONNECT request ID is log-safe"),
                        ),
                );
            }
            if matches!(self.mode, DecisionMode::Deny) {
                return ProviderOutcome::Respond(local_response(
                    &request,
                    Arc::clone(&self.clock),
                    403,
                    b"denied".to_vec(),
                ));
            }
            let plan = forwarding_plan(
                &request,
                self.identity.clone(),
                &self.snapshot,
                self.credential.clone(),
                self.roots.clone(),
            );
            let route = Route::direct_origin();
            let prepared = lock(&self.preflight)
                .take()
                .expect("factory prepared one semantic target")
                .bind_for_request(&request, HttpProtocol::Http1, &route, &self.network)
                .expect("preflight binds to admitted request");
            *lock(&self.target) = Some(prepared);
            let plan = StandaloneTrusted::validate(plan, &request, &self.snapshot)
                .expect("fixture plan validates as StandaloneTrusted");
            ProviderOutcome::Forward { plan, request }
        })
    }
}

impl StandaloneDispatch for ConsumerContext {
    type Output = StandaloneTerminal;

    fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
        Box::pin(async move { panic!("valid standalone output failed closed: {error:?}") })
    }

    fn respond(
        &self,
        response: http_access_runtime::RuntimeResponse,
    ) -> BoxFuture<'_, Self::Output> {
        Box::pin(std::future::ready(StandaloneTerminal::Local {
            response: Box::new(response),
            close_connection: !self.is_outer_connect,
        }))
    }

    fn synthesize(
        &self,
        response: http_access_runtime::HttpUnitSyntheticResponse,
    ) -> BoxFuture<'_, Self::Output> {
        let (response, connection) = response.into_parts();
        Box::pin(std::future::ready(StandaloneTerminal::Local {
            response: Box::new(response),
            close_connection: matches!(
                connection,
                http_access_runtime::HttpUnitConnectionDisposition::Close
            ),
        }))
    }

    fn forward(&self, exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
        self.proof.forward_dispatches.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let prepared = lock(&self.target)
                .take()
                .expect("decision bound one target before dispatch");
            let target = self
                .network
                .resolve(prepared, &self.cancellation)
                .await
                .expect("forward dispatch resolves allowed target once");
            let plan = exchange.plan_arc();
            let mut resources = ForwardingResources::new(
                ForwardingAdmission::new(&plan, test_body_storage_accounting(), ()),
                ForwardingRetention::new(&plan, self.snapshot.clone()),
                self.cancellation.clone(),
                ForwardingTerminalOwner::new(RecordingTerminal {
                    proof: Arc::clone(&self.proof),
                }),
            )
            .with_observation(RecordingObservation {
                proof: Arc::clone(&self.proof),
            });
            if let Some(credential) = self.credential.clone() {
                let descriptor = CredentialDescriptor::new(
                    credential,
                    CredentialPurpose::Bearer,
                    http_access_types::CredentialTransportRequirement::TlsRequired,
                    CredentialProfile::StandaloneTrusted,
                    CredentialLimits::new(SECRET.len(), SECRET.len())
                        .expect("credential limits are exact"),
                )
                .expect("descriptor matches plan credential");
                let buffers: Arc<dyn CredentialBufferContext> = Arc::new(BufferAuthority);
                let preparation = CredentialProgram::prepare(
                    CredentialRequestSession::new(
                        Arc::clone(&plan),
                        CredentialProfile::StandaloneTrusted,
                    ),
                    vec![descriptor],
                    buffers,
                )
                .expect("credential program projects");
                let peak = preparation.projection().simultaneous_peak_bytes();
                let program = preparation.admit(peak).expect("credential program admits");
                resources = resources.with_credentials(
                    ForwardingCredentials::new(
                        Arc::clone(&plan),
                        program,
                        SyntheticResolver {
                            proof: Arc::clone(&self.proof),
                        },
                    )
                    .expect("credential program retains exact plan binding"),
                );
            }
            let forwarding = StandaloneForwarding::new(
                Arc::clone(&self.executor),
                exchange,
                target,
                resources,
                (),
                None,
                None,
            )
            .expect("ordinary forwarding state is coherent");
            StandaloneTerminal::Forward(Box::new(forwarding))
        })
    }
}

fn body_bounds() -> BodyBounds {
    BodyBounds::new(BODY_LIMIT, BODY_LIMIT, BODY_LIMIT, 0, 0, 5_000).expect("body bounds are valid")
}

fn wire_limits() -> BodyLimits {
    BodyLimits::new(BODY_LIMIT, BODY_LIMIT, 8, 4, BODY_LIMIT, 0, 0)
        .expect("wire body limits are valid")
}

fn local_response(
    request: &RuntimeRequest,
    clock: Arc<SystemClock>,
    status: u16,
    bytes: Vec<u8>,
) -> http_access_runtime::RuntimeResponse {
    let policy = request
        .local_response_policy(
            body_bounds(),
            1,
            usize::try_from(BODY_LIMIT).expect("body limit fits usize"),
        )
        .expect("live request can select local response bounds");
    let deadline = clock.monotonic_millis() + body_bounds().idle_millis();
    let chunks = if bytes.is_empty() {
        Vec::new()
    } else {
        vec![bytes]
    };
    let body = RuntimeBody::from_chunks(
        chunks,
        body_bounds(),
        clock,
        BodyBudget::new(
            64 * 1024,
            test_body_storage_accounting(),
            BodyRetention::Replayable,
        )
        .expect("response body budget is valid"),
        deadline,
    )
    .expect("local response body is bounded");
    http_access_runtime::RuntimeResponse::new(status, Vec::new(), body, policy)
        .expect("local response matches selected policy")
}

fn forwarding_plan(
    request: &RuntimeRequest,
    identity: SnapshotIdentity,
    snapshot: &SnapshotLease,
    credential: Option<CredentialRef>,
    roots: Option<TlsRootsRef>,
) -> ForwardingPlan {
    let origin = request.facts().url().clone();
    let security = match origin.scheme() {
        HttpScheme::Http => TransportSecurity::Cleartext,
        HttpScheme::Https => TransportSecurity::Tls(ClientTlsIntent::new(
            origin.authority().host().clone(),
            TlsTrust::CustomRoots(roots.expect("HTTPS fixture has custom roots")),
        )),
    };
    ForwardingPlan::new(ForwardingPlanInput {
        snapshot_identity: identity,
        request_binding: request.binding().expect("request is live"),
        origin,
        origin_protocol: HttpProtocol::Http1,
        route: Route::direct_origin(),
        origin_security: security,
        managed_network_policy: None,
        timeouts: StageTimeouts::new(5_000, 5_000, 5_000, 5_000)
            .expect("stage timeouts are bounded"),
        request_body: RequestBodyPolicy::new(
            BodyRepresentation::PreservedContentCoded,
            wire_limits(),
            TrailerPolicy::Deny,
        )
        .expect("request body policy is coherent"),
        response: ResponsePolicy::new(wire_limits(), 5_000, RedirectPolicy::ReturnToCaller)
            .expect("response policy is coherent"),
        request_mutation_batches: Vec::new(),
        response_mutation_batches: Vec::new(),
        redaction: None,
        capture: None,
        upgrade: UpgradePolicy::Deny,
        provenance: DecisionProvenance::new(
            snapshot.generation(),
            EffectivePolicy::Default,
            DecisionReason::new(DecisionReasonCategory::Policy, 1),
            None,
        ),
        credential_mutations: credential
            .map(|reference| {
                CredentialMutation::bearer(
                    reference,
                    http_access_types::CredentialTransportRequirement::TlsRequired,
                )
            })
            .into_iter()
            .collect(),
    })
    .expect("standalone forwarding plan is coherent")
}

struct SnapshotFixture {
    identity: SnapshotIdentity,
    lease: SnapshotLease,
    credential: Option<CredentialRef>,
    roots: Option<TlsRootsRef>,
    executor_trust: TlsTrust,
}

fn snapshot_fixture(use_tls: bool, use_credential: bool) -> SnapshotFixture {
    let identity = SnapshotIdentity::new();
    let generation = PolicyGeneration::new(1).expect("generation is nonzero");
    let credential = use_credential.then(|| {
        CredentialRef::new(
            identity.clone(),
            StableId::new("standalone-consumer-credential").expect("stable credential id"),
            1,
        )
        .expect("credential reference is valid")
    });
    let root_der = base64::engine::general_purpose::STANDARD
        .decode(ROOT_CERT_DER_BASE64)
        .expect("fixed root certificate is base64");
    let system_trust = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::System,
        TlsTrustGeneration::new(generation.get()).expect("generation is nonzero"),
        std::slice::from_ref(&root_der),
        &[],
    )
    .expect("fixture certificate prepares as system trust");
    let system_registration =
        TlsTrustRegistration::system(system_trust).expect("system trust registration is valid");
    let (roots, mut registrations, executor_trust) = if use_tls {
        let prepared_trust = prepare_tls_client_trust_from_conformance_der(
            TlsClientTrustMode::Custom,
            TlsTrustGeneration::new(generation.get()).expect("generation is nonzero"),
            &[],
            std::slice::from_ref(&root_der),
        )
        .expect("fixture certificate prepares as custom trust");
        let registration = TlsTrustRegistration::custom(
            identity.clone(),
            StableId::new("standalone-consumer-roots").expect("stable roots id"),
            1,
            prepared_trust,
        )
        .expect("custom trust registration is valid");
        let TlsTrust::CustomRoots(reference) = registration.selector() else {
            unreachable!("custom registration derives a custom selector");
        };
        let reference = reference.clone();
        (
            Some(reference.clone()),
            vec![registration],
            TlsTrust::CustomRoots(reference),
        )
    } else {
        (None, Vec::new(), TlsTrust::SystemRoots)
    };
    registrations.push(system_registration);
    let registries = credential.as_ref().map_or_else(
        || SnapshotRegistries::empty(&identity),
        |credential| {
            SnapshotRegistries::new(&identity, std::slice::from_ref(credential), &[], &[])
                .expect("credential registry is valid")
        },
    );
    let lease = SnapshotLease::new(SnapshotLeaseInput {
        identity: identity.clone(),
        generation,
        sensitive_headers: Vec::new(),
        registries,
        managed_network_policies: Vec::new(),
        tls_trust: registrations,
        resource_limits: RuntimeResourceLimits::new(1 << 20, 1 << 20, 1 << 20)
            .expect("runtime limits are valid"),
        templates: Vec::new(),
        handles: Vec::new(),
    })
    .expect("standalone snapshot is coherent");
    SnapshotFixture {
        identity,
        lease,
        credential,
        roots,
        executor_trust,
    }
}

#[derive(Default)]
struct SocketServices {
    failures: Mutex<Vec<String>>,
}

impl OriginalDestinationProvider for SocketServices {
    fn original_destination(&self, stream: &TcpStream) -> Result<SocketAddr, RuntimeError> {
        stream
            .local_addr()
            .map_err(|_| RuntimeError::ServiceFailure)
    }
}

impl LocalAddressProvider for SocketServices {
    fn is_local_address(&self, address: IpAddr) -> Result<bool, RuntimeError> {
        Ok(address.is_loopback())
    }
}

impl ListenerFailureObserver for SocketServices {
    fn listener_failed(&self, mode: ListenerMode, error: RuntimeError) {
        lock(&self.failures).push(format!("{mode:?}:{error:?}"));
    }

    fn connection_rejected(
        &self,
        mode: ListenerMode,
        transport: ListenerTransport,
        error: RuntimeError,
    ) {
        lock(&self.failures).push(format!("{mode:?}:{transport:?}:{error:?}"));
    }
}

struct StartedProxy {
    address: SocketAddr,
    runtime: Arc<ListenerRuntime>,
    upgrade: Arc<UpgradeRuntime>,
}

impl StartedProxy {
    async fn shutdown(self) {
        self.runtime.shutdown_and_wait(None).await;
        let deadline = Instant::now() + Duration::from_secs(2);
        self.upgrade.begin_shutdown(Some(deadline));
        self.upgrade.shutdown_and_wait(Some(deadline)).await;
    }
}

fn start_proxy(
    mode: DecisionMode,
    use_tls_origin: bool,
    use_credential: bool,
    mitm: Option<Arc<MitmTlsAcceptor>>,
    proof: Arc<ProofState>,
) -> StartedProxy {
    let socket = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind explicit listener");
    let address = socket.local_addr().expect("read explicit listener address");
    let connect_policy = if mitm.is_some() {
        Http1ConnectPolicy::Mitm
    } else {
        Http1ConnectPolicy::Deny
    };
    let protocols =
        HttpProtocolSet::new(vec![HttpProtocol::Http1]).expect("HTTP/1 protocol set is valid");
    let config = ListenerConfig::explicit_http(
        protocols.clone(),
        connect_policy,
        ListenerIdentityContract::disabled(),
        ListenerLimits::new(16, 16, Duration::from_secs(5)).expect("listener limits are valid"),
    )
    .expect("explicit listener config is valid");
    let bundle = PreboundListenerBundle::new(vec![
        PreboundListener::new(config, PreboundListenerEndpoint::Tcp(socket))
            .expect("prebound listener is valid"),
    ])
    .expect("one-listener bundle is valid");
    let network = Arc::new(ForwardingNetworkGuard::system(
        ForwardingNetworkFacts::new(vec![address], None, None, None)
            .expect("network protection facts are valid"),
    ));
    let snapshot = snapshot_fixture(use_tls_origin, use_credential);
    let cancellation = ForwardingCancellation::new();
    let allowed_routes = AllowedForwardingRoutes::new(
        snapshot.identity.clone(),
        Route::direct_origin(),
        http_access_types::AllowedForwardingRouteSet::new(Vec::new(), Vec::new()),
    )
    .expect("standalone forwarding routes are valid");
    let executor = Arc::new(
        ForwardingExecutor::activate(
            Arc::clone(&network),
            protocols,
            snapshot.executor_trust.clone(),
            allowed_routes,
            None,
            None,
            &snapshot.lease,
            &cancellation,
        )
        .expect("standalone forwarding executor activates"),
    );
    let upgrade = UpgradeRuntime::activate(UpgradeRuntimeLimits::new(
        4,
        64 * 1024,
        8 * 1024,
        Duration::from_secs(5),
    ))
    .expect("upgrade runtime activates");
    let clock = SystemClock::new();
    let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConsumerFactory {
        mode,
        clock,
        identity: snapshot.identity,
        snapshot: snapshot.lease,
        network,
        executor,
        credential: snapshot.credential,
        roots: snapshot.roots,
        proof,
    });
    let socket_services = Arc::new(SocketServices::default());
    let services = ListenerServices::new(
        Arc::clone(&socket_services) as Arc<dyn OriginalDestinationProvider>,
        Arc::clone(&socket_services) as Arc<dyn LocalAddressProvider>,
        socket_services as Arc<dyn ListenerFailureObserver>,
        ListenerTlsAcceptors::new(None, mitm, None, None),
        Arc::new(UnavailableBearerAdmission),
        factory,
        Arc::clone(&upgrade),
    );
    let runtime = Arc::new(ListenerRuntime::start(bundle, services).expect("listener starts"));
    assert!(runtime.is_ready());
    StartedProxy {
        address,
        runtime,
        upgrade,
    }
}

struct PrivateDirectory(PathBuf);

impl PrivateDirectory {
    fn create() -> Self {
        let suffix = NEXT_STORAGE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "access-runtime-standalone-consumer-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("create private fixture parent");
        Self(path)
    }

    fn ca_root(&self) -> PrivateStorageRoot {
        PrivateStorageRoot::open_or_create(&self.0.join("mitm")).expect("open private CA root")
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn generated_mitm() -> (PrivateDirectory, Arc<MitmTlsAcceptor>, Vec<Vec<u8>>) {
    let directory = PrivateDirectory::create();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("wall clock follows Unix epoch")
            .as_secs(),
    )
    .expect("Unix time fits i64");
    let authority = GeneratedCertificateAuthority::open_or_generate(directory.ca_root(), now)
        .expect("generate neutral MITM CA");
    let ca_chain = authority.public_ca_chain_der();
    let manager = Arc::new(
        authority
            .into_identity_manager(MitmLimits::new(8).expect("identity cache limit is valid"))
            .expect("activate generated identity manager"),
    );
    let acceptor = Arc::new(MitmTlsAcceptor::new(
        manager,
        HttpProtocolSet::new(vec![HttpProtocol::Http1]).expect("HTTP/1 set is valid"),
    ));
    (directory, acceptor, ca_chain)
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 64 * 1024, "HTTP head exceeded fixture limit");
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.expect("read HTTP head");
        head.push(byte[0]);
    }
    head
}

async fn read_to_end_bounded(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut wire = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut wire))
        .await
        .expect("response completes before timeout")
        .expect("read complete response");
    assert!(wire.len() <= 64 * 1024, "response exceeded fixture limit");
    wire
}

async fn remote_authenticated_identity() -> AuthenticatedIdentity {
    use access_identity::IdentityResolver as _;

    let fingerprint_key = access_identity::IdentityFingerprintKey::generate()
        .expect("generate identity fingerprint key");
    let authority = access_identity::AuthorityId::new("aw").expect("authority is valid");
    let audience =
        access_identity::IdentityAudience::new("standalone-consumer").expect("audience is valid");
    let principal =
        access_identity::PrincipalId::new("remote-workload").expect("principal is valid");
    let resolver =
        access_identity::StaticResolverBuilder::new(authority, audience.clone(), &fingerprint_key)
            .principals(vec![access_identity::StaticPrincipal {
                id: principal.clone(),
                kind: access_identity::PrincipalKind::ServiceAccount,
            }])
            .tokens(vec![access_identity::StaticToken {
                id: access_identity::TokenId::new("remote-token").expect("token ID is valid"),
                principal,
                bearer: SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF")
                    .expect("bearer is valid"),
            }])
            .build()
            .expect("static resolver is valid");
    resolver
        .resolve(
            SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").expect("bearer is valid"),
            &audience,
            Instant::now() + Duration::from_secs(2),
            &ForwardingCancellation::new(),
        )
        .await
        .expect("fixture bearer resolves")
}

/// Mints the identity a dynamic resolver would return for the fixture bearer.
fn remote_dynamic_identity() -> AuthenticatedIdentity {
    let authority = access_identity::AuthorityId::new("aw").expect("authority is valid");
    let limits = access_identity::DynamicIdentityLimits::new(authority.clone(), 64, 4, 32)
        .expect("declared ceilings are within the shared bounds");
    AuthenticatedIdentity::dynamic(
        PrincipalRef::new(
            authority.clone(),
            access_identity::PrincipalId::new("remote-dynamic-workload")
                .expect("principal is valid"),
            access_identity::PrincipalKind::User,
        ),
        vec![access_identity::GroupRef::new(
            authority,
            access_identity::GroupId::new("engineering").expect("group is valid"),
        )],
        None,
        access_identity::IdentityStamp::new([0x3c; 32]),
        Some(access_identity::IdentityAttachment::new(Arc::new(
            RemoteProductFacts {
                label: "remote-product-facts",
            },
        ))),
        &limits,
    )
    .expect("dynamic identity is within its declared ceilings")
}

#[tokio::test]
async fn remote_access_flow_consumer_executes_request_with_non_source_binding_sentinel() {
    remote_access_flow_consumer_executes_request(remote_authenticated_identity().await, None).await;
    remote_access_flow_consumer_executes_request(
        remote_dynamic_identity(),
        Some("remote-product-facts"),
    )
    .await;
}

async fn remote_access_flow_consumer_executes_request(
    identity: AuthenticatedIdentity,
    expected_product_facts: Option<&'static str>,
) {
    let principal = identity.principal().clone();
    let retirement = ForwardingCancellation::new();
    let admission = RemoteAdmission {
        identity,
        retirement: retirement.clone(),
    };
    let destination = AccessFlowDestination::new(Ipv4Addr::new(198, 51, 100, 8), 8_080).unwrap();
    let (mut client, server) = tokio::io::duplex(8 * 1024);
    write_access_flow_preface(
        &mut client,
        destination,
        &IdentityPresentation::Bearer(
            SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").expect("bearer is valid"),
        ),
        None,
    )
    .await
    .expect("write remote Access Flow preface");
    let accept_cancellation = ForwardingCancellation::new();
    let accepted = AccessFlowAcceptor::new(
        AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
        access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(8_080).unwrap()]).unwrap(),
    )
    .accept(
        EstablishedAccessFlowChannel::new(server, (), AccessFlowIngressOrigin::RemoteAccessFlow),
        Instant::now() + Duration::from_secs(2),
        &accept_cancellation,
        &admission,
    )
    .await
    .expect("admit remote Access Flow");

    let request_binding_peer = Arc::new(Mutex::new(None));
    let upgrade = Arc::new(
        UpgradeRuntime::activate(UpgradeRuntimeLimits::new(
            1,
            64 * 1024,
            8 * 1024,
            Duration::from_secs(2),
        ))
        .expect("upgrade runtime activates"),
    );
    let service = HttpAccessFlowService::new(
        ListenerTlsAcceptors::new(None, None, None, None),
        Arc::new(UnavailableBearerAdmission),
        Arc::new(RemoteDenyFactory {
            clock: SystemClock::new(),
            principal,
            expected_product_facts,
            request_binding_peer: Arc::clone(&request_binding_peer),
        }),
        Arc::clone(&upgrade),
    );
    let served = tokio::spawn(async move {
        service
            .serve_access_flow(
                accepted,
                Some("192.0.2.41".parse().unwrap()),
                ListenerConfig::transparent_http(
                    HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                    ListenerIdentityContract::required_x_aw_identity_token(),
                    ListenerLimits::new(4, 8, Duration::from_secs(2)).unwrap(),
                )
                .unwrap(),
                &ForwardingCancellation::new(),
            )
            .await
    });
    client
        .write_all(
            b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\nconnection: close\r\n\r\n",
        )
        .await
        .expect("write remote HTTP request");
    let response = read_to_end_bounded(&mut client).await;
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert_eq!(
        *lock(&request_binding_peer),
        Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    );
    assert_eq!(
        served.await.expect("remote service task joins").unwrap(),
        HttpAccessConnectionOutcome::Complete
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    upgrade.begin_shutdown(Some(deadline));
    upgrade.shutdown_and_wait(Some(deadline)).await;
    retirement.cancel();
}

async fn plain_origin(proof: Arc<ProofState>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind cleartext origin");
    let address = listener
        .local_addr()
        .expect("read cleartext origin address");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept cleartext origin");
        proof.origin_accepts.fetch_add(1, Ordering::SeqCst);
        let request = read_head(&mut stream).await;
        let request = String::from_utf8(request).expect("origin request is ASCII");
        assert!(request.starts_with("GET /resource HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await
            .expect("write cleartext origin response");
    });
    (address, task)
}

async fn denied_origin_probe(proof: Arc<ProofState>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind denied origin probe");
    let address = listener
        .local_addr()
        .expect("read denied origin probe address");
    let task = tokio::spawn(async move {
        if tokio::time::timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_ok()
        {
            proof.origin_accepts.fetch_add(1, Ordering::SeqCst);
            panic!("denied request reached its live origin");
        }
    });
    (address, task)
}

#[derive(Clone, Copy)]
enum TlsOriginMode {
    Respond,
    FailAfterRequest,
}

async fn tls_origin(
    proof: Arc<ProofState>,
    mode: TlsOriginMode,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind TLS origin");
    let address = listener.local_addr().expect("read TLS origin address");
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept TLS origin");
        proof.origin_accepts.fetch_add(1, Ordering::SeqCst);
        let certificate = CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(SERVER_CERT_DER_BASE64)
                .expect("fixed server certificate is base64"),
        );
        let key = PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(SERVER_KEY_DER_BASE64)
                .expect("fixed server key is base64"),
        );
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .expect("fixed server certificate and key match");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut tls = TlsAcceptor::from(Arc::new(config))
            .accept(stream)
            .await
            .expect("runtime authenticates fixture origin");
        let request = read_head(&mut tls).await;
        let request = String::from_utf8(request).expect("TLS request head is ASCII");
        assert!(request.starts_with("GET /inside HTTP/1.1\r\n"));
        assert!(request.contains("\r\nauthorization: Bearer standalone-consumer-secret\r\n"));
        if matches!(mode, TlsOriginMode::Respond) {
            tls.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\ninside",
            )
            .await
            .expect("write TLS origin response");
            tls.shutdown().await.expect("close TLS origin response");
        }
    });
    (address, task)
}

fn trusted_mitm_connector(ca_chain: Vec<Vec<u8>>) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in ca_chain {
        roots
            .add(CertificateDer::from(certificate))
            .expect("generated CA certificate is trusted");
    }
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

async fn connect_mitm_request(
    proxy: SocketAddr,
    origin: SocketAddr,
    connector: &TlsConnector,
) -> Vec<u8> {
    let mut client = TokioTcpStream::connect(proxy)
        .await
        .expect("connect explicit listener");
    client
        .write_all(format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .expect("write CONNECT request");
    let outer = read_head(&mut client).await;
    assert!(
        outer.starts_with(b"HTTP/1.1 200 "),
        "unexpected CONNECT response: {}",
        String::from_utf8_lossy(&outer)
    );
    let server_name = ServerName::IpAddress(Ipv4Addr::LOCALHOST.into());
    let mut tls = connector
        .connect(server_name, client)
        .await
        .expect("complete CONNECT MITM TLS handshake");
    tls.write_all(
        format!("GET /inside HTTP/1.1\r\nHost: {origin}\r\nconnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("write inner HTTPS request");
    read_to_end_bounded(&mut tls).await
}

async fn wait_for_terminal(proof: &ProofState) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while lock(&proof.terminal).is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("terminal record appears before timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_explicit_http_forwards() {
    let proof = Arc::new(ProofState::default());
    let (origin, origin_task) = plain_origin(Arc::clone(&proof)).await;
    let proxy = start_proxy(
        DecisionMode::Forward,
        false,
        false,
        None,
        Arc::clone(&proof),
    );
    let mut client = TokioTcpStream::connect(proxy.address)
        .await
        .expect("connect explicit listener");
    client
        .write_all(
            format!(
                "GET http://{origin}/resource HTTP/1.1\r\nHost: {origin}\r\nconnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write explicit HTTP request");
    let response = read_to_end_bounded(&mut client).await;
    assert!(response.starts_with(b"HTTP/1.1 200 "));
    assert!(response.ends_with(b"\r\n\r\nok"));
    origin_task.await.expect("cleartext origin joins");
    wait_for_terminal(&proof).await;
    assert_eq!(proof.forward_dispatches.load(Ordering::SeqCst), 1);
    assert_eq!(proof.origin_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(lock(&proof.terminal).as_slice(), ["terminal:Completed"]);
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_connect_mitm_forwards_and_injects_secret_privately() {
    let proof = Arc::new(ProofState::default());
    let (origin, origin_task) = tls_origin(Arc::clone(&proof), TlsOriginMode::Respond).await;
    let (_directory, acceptor, ca_chain) = generated_mitm();
    let connector = trusted_mitm_connector(ca_chain);
    let proxy = start_proxy(
        DecisionMode::Forward,
        true,
        true,
        Some(acceptor),
        Arc::clone(&proof),
    );
    let response = connect_mitm_request(proxy.address, origin, &connector).await;
    assert!(response.starts_with(b"HTTP/1.1 200 "));
    assert!(response.ends_with(b"\r\n\r\ninside"));
    origin_task.await.expect("TLS origin joins");
    wait_for_terminal(&proof).await;
    assert_eq!(proof.forward_dispatches.load(Ordering::SeqCst), 1);
    assert_eq!(proof.credential_resolutions.load(Ordering::SeqCst), 1);
    assert_eq!(proof.origin_accepts.load(Ordering::SeqCst), 1);
    assert!(!lock(&proof.observation).is_empty());
    assert!(!lock(&proof.capture).is_empty());
    assert!(!lock(&proof.sanitized_log).is_empty());
    assert!(!lock(&proof.terminal).is_empty());
    proof.assert_secret_absent();
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_deny_precedes_dns_and_credential_resolution() {
    let proof = Arc::new(ProofState::default());
    let (origin, origin_task) = denied_origin_probe(Arc::clone(&proof)).await;
    let proxy = start_proxy(DecisionMode::Deny, false, true, None, Arc::clone(&proof));
    let mut client = TokioTcpStream::connect(proxy.address)
        .await
        .expect("connect explicit listener");
    client
        .write_all(
            format!(
                "GET http://{origin}/resource HTTP/1.1\r\nHost: {origin}\r\nconnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write denied request");
    let response = read_to_end_bounded(&mut client).await;
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert!(
        response
            .windows(b"denied".len())
            .any(|wire| wire == b"denied"),
        "typed denial body must be published: {}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(proof.forward_dispatches.load(Ordering::SeqCst), 0);
    assert_eq!(proof.credential_resolutions.load(Ordering::SeqCst), 0);
    assert_eq!(proof.origin_accepts.load(Ordering::SeqCst), 0);
    assert!(lock(&proof.terminal).is_empty());
    origin_task.await.expect("denied origin probe joins");
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_shutdown_joins_and_releases_listener() {
    let proof = Arc::new(ProofState::default());
    let proxy = start_proxy(DecisionMode::Deny, false, false, None, Arc::clone(&proof));
    let mut established = TokioTcpStream::connect(proxy.address)
        .await
        .expect("establish connection before shutdown");
    established
        .write_all(b"GET http://held.invalid/ HTTP/1.1\r\nHost: held.invalid")
        .await
        .expect("write intentionally incomplete request head");
    tokio::time::sleep(Duration::from_millis(50)).await;
    proxy.runtime.begin_shutdown();
    proxy.runtime.stop_admission_and_wait_closed().await;
    let rebound = StdTcpListener::bind(proxy.address)
        .expect("admission barrier releases listener before established connection");
    assert_eq!(
        rebound.local_addr().expect("read rebound address"),
        proxy.address
    );
    let mut eof_probe = [0_u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), established.read(&mut eof_probe))
            .await
            .is_err(),
        "established connection must remain owned across the admission barrier"
    );
    drop(rebound);
    established
        .shutdown()
        .await
        .expect("release established client");
    drop(established);
    proxy.runtime.shutdown_and_wait(None).await;
    let deadline = Instant::now() + Duration::from_secs(2);
    proxy.upgrade.begin_shutdown(Some(deadline));
    proxy.upgrade.shutdown_and_wait(Some(deadline)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_origin_failure_after_secret_injection_is_sanitized() {
    let proof = Arc::new(ProofState::default());
    let (origin, origin_task) =
        tls_origin(Arc::clone(&proof), TlsOriginMode::FailAfterRequest).await;
    let (_directory, acceptor, ca_chain) = generated_mitm();
    let connector = trusted_mitm_connector(ca_chain);
    let proxy = start_proxy(
        DecisionMode::Forward,
        true,
        true,
        Some(acceptor),
        Arc::clone(&proof),
    );
    let response = connect_mitm_request(proxy.address, origin, &connector).await;
    lock(&proof.failure_wire).push(response.clone());
    assert!(response.starts_with(b"HTTP/1.1 502 "));
    origin_task.await.expect("failing TLS origin joins");
    wait_for_terminal(&proof).await;
    assert_eq!(proof.credential_resolutions.load(Ordering::SeqCst), 1);
    assert_eq!(proof.origin_accepts.load(Ordering::SeqCst), 1);
    assert!(
        lock(&proof.terminal)
            .iter()
            .any(|record| record == "terminal:Failed")
    );
    assert!(lock(&proof.observation).iter().any(|record| {
        record == "observation:local-response status=502 body=\"upstream failed\\n\""
    }));
    assert!(!lock(&proof.observation).is_empty());
    assert!(!lock(&proof.capture).is_empty());
    assert!(!lock(&proof.sanitized_log).is_empty());
    assert!(!lock(&proof.failure_wire).is_empty());
    assert!(!lock(&proof.terminal).is_empty());
    proof.assert_secret_absent();
    proxy.shutdown().await;
}
