use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener};
use std::num::{NonZeroU16, NonZeroUsize};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_execution_context::ExecutionContext;
use access_flow::{
    AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput, AccessFlowAdmissionOutcome,
    AccessFlowAllowedPresentations, AccessFlowDestination, AccessFlowIngressOrigin,
    AccessFlowPreface, AccessFlowWireVersion, write_access_flow_preface,
};
use access_flow_conformance::{
    ADAPTER_PARITY_CONTRACT_VERSION, AWAF_WIRE_VERSIONS, FixturePresentationKind,
    NormalizedAccessFlowTransport, TLS_PKI_FIXTURE_CONTRACT_VERSION, load_adapter_parity_fixture,
    load_awaf_vector_suite, load_tls_pki_fixture, project_relay_plan,
};
use access_flow_relay::{
    AccessFlowChannelFailure, AccessFlowConnectContext, AccessFlowConnector, AccessFlowRelay,
    AccessFlowRelayPlan, AccessFlowRelayResourceBudget, AccessFlowRoute, AccessFlowRouteName,
    NoopAccessFlowRelayObserver,
};
use access_flow_tls::{
    ACCESS_FLOW_TLS_ALPN_V1, ACCESS_FLOW_TLS_ALPN_V2, DEFAULT_MAX_HANDSHAKES, TlsAccessFlowAddress,
    TlsAccessFlowClientEndpoint, TlsAccessFlowClientLimits, TlsAccessFlowConnector,
    TlsAccessFlowHandshakeTimeout, TlsAccessFlowPerSourceLimits, TlsAccessFlowServerAdapter,
    TlsAccessFlowServerChannel, TlsAccessFlowServerLimits, TlsAccessFlowTcpListener,
    TlsAccessFlowVersion,
};
use access_flow_unix::{
    NormalizedUnixSocketPath, UnixAccessFlowConnector, UnixAccessFlowEndpoint, UnixExecutionTarget,
    UnixSocketMode,
};
use access_identity::{
    AdmittedIdentity, AuthenticatedIdentity, AuthorityId, DynamicIdentityLimits, GroupId, GroupRef,
    IdentityAttachment, IdentityAttribution, IdentityAudience, IdentityContext, IdentityError,
    IdentityFingerprintKey, IdentityPresentation, IdentityResolver, IdentityStamp, IdentityState,
    PrincipalId, PrincipalKind, PrincipalRef, ProviderIdentityProjection, SensitiveBearer,
    StaticPrincipal, StaticResolverBuilder, StaticToken, TokenId, identity_binding,
};
use access_processor_conformance::{ClassPolicy, Diagnostics, Scenario, ScriptedProcessor};
use access_processor_protocol::SessionLimits as ProcessorSessionLimits;
use access_rpc_framing::{
    FrameBody, FrameBodyLimit, FrameError, FrameKind, FrameProtocol, client_exchange,
    receive_request,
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
    GeneratedCertificateAuthority, GeneratedStorageError, MitmIdentityManager, MitmLimits,
    MitmTlsAcceptor, MitmTlsError, MitmTlsSession, MitmTransport, PreparedConnectTlsAcceptor,
    PrivateStorageRoot, StaticTlsAcceptor, StaticTlsIdentity, TrustedIdentityFiles,
};
use http_access_policy_acl::{
    DefaultDecision, EvaluationInput, MatchedEffects, PolicyEvaluation, TrafficPolicySnapshot,
};
use http_access_redaction::{
    ExternalLiteralBinding, ExternalLiteralSlot, PreparedRedactionSnapshot, RedactionLimits,
    RedactionProfileSpec, RedactionRuleSpec, RedactionSnapshot, RedactionSnapshotSpec,
    RulePayloads, SecretLiteral,
};
use http_access_runtime::{
    BestEffortAdmission, CapacityAction, EntityCoding, HttpEntityDecoders, HttpIdentityAdmission,
    HttpRequestUnit, HttpUnitBinding, HttpUnitBindingInput, HttpUnitContent, HttpUnitControl,
    HttpUnitDecision, HttpUnitFailureAction, HttpUnitGate, HttpUnitHook, HttpUnitReplacementGrant,
    HttpUnitStagedOutputs, IntegrityBoundEntityPolicy, ListenerConfig, ListenerFailureObserver,
    ListenerRuntime, ListenerServices, ListenerTlsAcceptors, LocalAddressProvider,
    ObservationQueue, ObservationSink, OriginalDestinationProvider, PayloadBudget,
    PreboundListener, PreboundListenerBundle, PreboundListenerEndpoint, RuntimeError,
    RuntimeResourceLimits, SnapshotLease, SnapshotRegistries, StandaloneRequestFactory,
    UpgradeAdmissionDenial, UpgradeAdmissionObserver, UpgradeAdmissionPlan,
    UpgradeAdmissionPlanError, UpgradeCaptureAttempt, UpgradeCaptureCompletion,
    UpgradeCaptureDirection, UpgradeCaptureFactory, UpgradeCaptureMessage, UpgradeLogicalMessage,
    UpgradeMessageAccounting, UpgradeMessageBinding, UpgradeMessageBindingInput,
    UpgradeMessageContent, UpgradeMessageContinuation, UpgradeMessageControl,
    UpgradeMessageDecision, UpgradeMessageDirectionProcessing, UpgradeMessageFailureAction,
    UpgradeMessageHook, UpgradeMessageLimits, UpgradeMessagePostPublication,
    UpgradeMessageProcessing, UpgradeMessageProcessingInput, UpgradeMessageReplacementGrant,
    UpgradeResourceAdmission, UpgradeRuntime, UpgradeRuntimeError, UpgradeRuntimeLimits,
    UpgradeSyntheticAfter, UpgradeSyntheticMessage, UpgradeSyntheticMessages,
};
use http_access_types::{
    AuditEventBinding, BodyFraming, BodyLimits, BodyMetadata, BodyObservation, BodyRepresentation,
    CanonicalAuthority, CanonicalHost, CanonicalUrl, CaptureEvent, CaptureEventPolicy,
    CredentialMutation, CredentialRef, DecisionAuditFacts, DecisionAuditFactsInput,
    DecisionAuditSource, DecisionDisposition, DecisionProvenance, DecisionReason,
    DecisionReasonCategory, EffectivePolicy, ForwardingPlan, ForwardingPlanInput, HttpMethod,
    HttpProtocol, HttpProtocolSet, HttpScheme, HttpVersion, IngressMode, InterceptedRequestFacts,
    PolicyGeneration, PolicyHeaderFacts, RedirectPolicy, RequestBinding, RequestBindingInput,
    RequestBodyPolicy, ResponsePolicy, Route, SensitiveHeaderPolicy, SnapshotIdentity, StableId,
    StageTimeouts, TerminalAuditEventBinding, TerminalAuditEventBindingInput, TerminalAuditResult,
    TrailerPolicy, TransportSecurity, UpgradePolicy,
};
use http_access_url::{CanonicalConnectTarget, CompiledUrlPattern, canonicalize_http_url};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn compile_processor_conformance_surface() {
    let limits = ProcessorSessionLimits {
        metadata_bytes: 1_024,
        attachment_count: 4,
        attachment_bytes_each: 4_096,
        attachment_bytes_total: 16_384,
        in_flight: 4,
        finalize_in_flight: 4,
        in_flight_bytes: 65_536,
    };
    let scenario = Scenario::permissive("consumer-exerciser", limits);
    let processor = ScriptedProcessor::new(
        scenario,
        ClassPolicy::Any,
        Arc::new(Diagnostics::disabled()),
    )
    .expect("consumer conformance scenario is valid");
    assert_eq!(processor.counters().sessions_admitted, 0);
}

struct ConsumerMitmTransport;

impl MitmTransport for ConsumerMitmTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn compile_mitm_acceptors(
    manager: Arc<MitmIdentityManager>,
    files: TrustedIdentityFiles,
    target: &CanonicalConnectTarget,
) -> Result<(), MitmTlsError> {
    let protocols = HttpProtocolSet::new(vec![HttpProtocol::Http2, HttpProtocol::Http1])
        .expect("protocol set is valid");
    let dynamic = MitmTlsAcceptor::new(manager, protocols.clone());
    let static_identity = StaticTlsIdentity::from_files(
        http_access_mitm::StaticTlsIdentityId::new("listener")
            .expect("static identity ID is valid"),
        files,
    )?
    .activate()?;
    let static_acceptor =
        StaticTlsAcceptor::new(static_identity, Vec::new(), Vec::new(), protocols)?;
    let deadline = Instant::now();

    let transparent = dynamic.accept_sni(Box::new(ConsumerMitmTransport), deadline);
    drop(transparent);
    let prepared = dynamic.prepare_connect(target, deadline);
    drop(prepared);
    let explicit = static_acceptor.accept(Box::new(ConsumerMitmTransport), deadline);
    drop(explicit);
    Ok(())
}

fn compile_prepared_connect(prepared: PreparedConnectTlsAcceptor) {
    let handshake = prepared.accept(Box::new(ConsumerMitmTransport));
    drop(handshake);
}

fn compile_mitm_session_io(mut session: Pin<&mut MitmTlsSession>, context: &mut Context<'_>) {
    let mut read = [0_u8; 16];
    let _ = session.as_mut().poll_read(context, &mut read);
    let _ = session.as_mut().poll_write(context, b"request");
    let _ = session.as_mut().poll_flush(context);
    let _ = session.as_mut().poll_shutdown(context);
    let _ = (session.protocol(), session.sni());
}

struct ConsumerBuffer(Vec<u8>);

struct ConsumerHttpUnitHook;

impl HttpUnitHook for ConsumerHttpUnitHook {
    fn process<'a>(
        &'a self,
        control: HttpUnitControl<'a>,
        unit: HttpRequestUnit<'a>,
    ) -> BoxAccessFuture<'a, HttpUnitDecision> {
        let _ = control.deadline_millis();
        let _ = control.cancellation().is_cancelled();
        let _ = unit.revision();
        let _ = unit.facts();
        let _ = unit.policy_header_facts();
        let _ = unit.method();
        let _ = unit.url();
        let _ = unit.version();
        let _ = unit.headers();
        let _ = unit.representation();
        let _ = unit.content_codings();
        let _ = unit.media_type();
        let _ = unit.is_integrity_bound();
        let _ = unit.identity();
        let _ = unit.execution_context();
        let _ = unit.content_len();
        unit.visit_content(|_| {});
        let _ = unit.trailers();
        Box::pin(async {
            HttpUnitDecision::Forward {
                content: HttpUnitContent::Retain,
                outputs: HttpUnitStagedOutputs::new(),
            }
        })
    }
}

fn compile_http_unit_gate_surface() {
    let hook: Arc<dyn HttpUnitHook> = Arc::new(ConsumerHttpUnitHook);
    let binding = HttpUnitBinding::new(HttpUnitBindingInput {
        representation: BodyRepresentation::PreservedContentCoded,
        replacement: Some(HttpUnitReplacementGrant::new(1_024)),
        outputs: Vec::new(),
        entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 1_024).unwrap()),
        integrity_bound: IntegrityBoundEntityPolicy::RejectMutation,
        on_failure: HttpUnitFailureAction::Deny,
        on_capacity: CapacityAction::Error,
        capacity_forwarding_budget: None,
        on_unsupported: HttpUnitFailureAction::Deny,
        on_oversize: HttpUnitFailureAction::Deny,
        streaming_guard: None,
    })
    .unwrap();
    let gate = HttpUnitGate::new(hook, binding);
    let call = gate.bind(1, Arc::new(NeverCancelled), None);
    drop(call);
}

impl CredentialExactBuffer for ConsumerBuffer {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

struct ConsumerReservation;

impl CredentialBatchReservation for ConsumerReservation {
    fn allocate_exact(
        &self,
        _class: CredentialAllocationClass,
        len: usize,
    ) -> Result<Box<dyn CredentialExactBuffer>, CredentialBufferError> {
        Ok(Box::new(ConsumerBuffer(vec![0; len])))
    }
}

struct ConsumerBuffers;

impl CredentialBufferContext for ConsumerBuffers {
    fn projected_maximum_allocation_bytes(
        &self,
        _class: CredentialAllocationClass,
        payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        payload_bytes
            .checked_add(std::mem::size_of::<ConsumerBuffer>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(CredentialBufferError::CapacityExhausted)
    }

    fn projected_maximum_conversion_bytes(
        &self,
        _rendered_values: usize,
        _rendered_payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        Ok(0)
    }

    fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError> {
        Ok(16)
    }

    fn reserve_batch(
        &self,
        _projection: CredentialResourceProjection,
        _composed_process_peak_bytes: u64,
    ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError> {
        Ok(Arc::new(ConsumerReservation))
    }
}

struct NeverCancelled;

impl AccessCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

struct ConsumerUpgradeCaptureAttempt;

impl UpgradeCaptureAttempt for ConsumerUpgradeCaptureAttempt {
    fn omit_body(&mut self) {}

    fn try_begin_frame(&mut self, _encoded_payload_bytes: usize) -> bool {
        true
    }

    fn try_push_fragment(&mut self, _fragment: &[u8]) -> bool {
        true
    }

    fn finish(self: Box<Self>, _completion: UpgradeCaptureCompletion) {}
}

struct ConsumerUpgradeCaptureFactory;

impl UpgradeCaptureFactory for ConsumerUpgradeCaptureFactory {
    fn try_begin(&self, message: UpgradeCaptureMessage) -> Option<Box<dyn UpgradeCaptureAttempt>> {
        let direction: UpgradeCaptureDirection = message.direction();
        let _ = (direction, message.class(), message.compressed());
        Some(Box::new(ConsumerUpgradeCaptureAttempt))
    }
}

struct ConsumerUpgradeMessageAccounting;

impl UpgradeMessageAccounting for ConsumerUpgradeMessageAccounting {
    fn try_charge(&self, _bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
        Ok(())
    }

    fn release(&self, _bytes: usize) {}
}

struct ConsumerUpgradeResources;

impl UpgradeResourceAdmission for ConsumerUpgradeResources {
    fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
        Ok(Box::new(()))
    }

    fn try_begin_protected_message(
        &self,
    ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
        Ok(Box::new(ConsumerUpgradeMessageAccounting))
    }
}

struct ConsumerUpgradeObserver;

impl UpgradeAdmissionObserver for ConsumerUpgradeObserver {
    fn admission_denied(&self, _denial: UpgradeAdmissionDenial) {}
}

struct ConsumerUpgradeMessageHook;

impl UpgradeMessageHook for ConsumerUpgradeMessageHook {
    fn try_observe(&self, message: UpgradeLogicalMessage<'_>) {
        let _ = (
            message.direction(),
            message.origin(),
            message.class(),
            message.compressed_on_wire(),
            message.sequence(),
            message.parent_sequence(),
            message.delivery_order(),
            message.generation(),
            message.payload(),
        );
    }

    fn try_observe_effective(
        &self,
        message: UpgradeLogicalMessage<'_>,
    ) -> Option<Box<dyn http_access_runtime::PublicationFence>> {
        let _ = (
            message.direction(),
            message.origin(),
            message.class(),
            message.compressed_on_wire(),
            message.sequence(),
            message.revision(),
            message.generation(),
            message.payload(),
        );
        None
    }

    fn delivery_complete(&self, completion: http_access_runtime::UpgradeMessageDeliveryCompletion) {
        let _ = (
            completion.direction(),
            completion.sequence(),
            completion.final_revision(),
            completion.publication_state(),
            completion.outcome(),
        );
    }

    fn source_complete(&self, completion: http_access_runtime::UpgradeMessageSourceCompletion) {
        let _ = (completion.direction(), completion.outcome());
    }

    fn process<'a>(
        &'a self,
        control: UpgradeMessageControl<'a>,
        message: UpgradeLogicalMessage<'a>,
    ) -> BoxAccessFuture<'a, UpgradeMessageDecision> {
        let _ = (control.budget(), control.cancellation().is_cancelled());
        let _ = message.payload();
        Box::pin(async {
            UpgradeMessageDecision::Continue(UpgradeMessageContinuation::new(
                UpgradeMessageContent::Retain,
                None,
            ))
        })
    }
}

fn compile_upgrade_runtime_surface(
    plan: &ForwardingPlan,
    snapshot: &SnapshotLease,
    redaction: Option<http_access_redaction::RedactionProfile>,
) -> Result<(), UpgradeRuntimeError> {
    let _ = ListenerRuntime::stop_admission_and_wait_closed;
    let limits = UpgradeRuntimeLimits::new(4, 1 << 20, 16 << 10, Duration::from_secs(30));
    let runtime = UpgradeRuntime::activate(limits)?;
    assert_eq!(runtime.limits(), limits);
    runtime.begin_shutdown(Some(std::time::Instant::now() + Duration::from_secs(1)));
    let shutdown =
        runtime.shutdown_and_wait(Some(std::time::Instant::now() + Duration::from_secs(1)));
    drop(shutdown);
    let message_limits = UpgradeMessageLimits::new(16 << 10, 1 << 20, 4, 16 << 10, 64 << 10, false)
        .expect("consumer message limits are valid");
    let payload_budget = PayloadBudget::new(message_limits.max_message_bytes())
        .expect("consumer payload capacity is positive");
    assert_eq!(
        payload_budget.maximum_bytes(),
        message_limits.max_message_bytes()
    );
    assert_eq!(payload_budget.used_bytes(), 0);
    let binding = UpgradeMessageBinding::new(UpgradeMessageBindingInput {
        replacement: Some(
            UpgradeMessageReplacementGrant::new(message_limits.max_message_bytes())
                .expect("consumer replacement bound is positive"),
        ),
        on_failure: UpgradeMessageFailureAction::Deny,
        on_capacity: CapacityAction::Error,
        post_publication: UpgradeMessagePostPublication::Close,
        decision_budget: Duration::from_secs(5),
        messages_independently_droppable: false,
        observe_synthetic: true,
    })
    .expect("consumer message binding is valid");
    let processing = UpgradeMessageProcessing::new(
        snapshot.receiver_processing_epoch(),
        message_limits,
        UpgradeMessageProcessingInput {
            client: Some(UpgradeMessageDirectionProcessing::new(
                binding,
                Arc::new(ConsumerUpgradeMessageHook),
            )),
            server: None,
        },
    )
    .expect("consumer replacement bound is within the message limit");
    let synthetic = UpgradeSyntheticMessages::new(
        vec![
            UpgradeSyntheticMessage::text(b"consumer".to_vec()).expect("consumer text is UTF-8"),
            UpgradeSyntheticMessage::binary(vec![0]),
        ],
        UpgradeSyntheticAfter::KeepOpen,
    )
    .expect("consumer synthesis is nonempty and bounded");
    assert_eq!(synthetic.after(), UpgradeSyntheticAfter::KeepOpen);
    drop(synthetic);
    let checked: Result<UpgradeAdmissionPlan, UpgradeAdmissionPlanError> =
        UpgradeAdmissionPlan::new(
            plan,
            redaction,
            Some(processing),
            None,
            Arc::new(ConsumerUpgradeResources),
            Arc::new(ConsumerUpgradeObserver),
        );
    drop(checked);
    Ok(())
}

impl CredentialCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }
}

struct ConsumerResolver;

impl CredentialResolver for ConsumerResolver {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        _cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let mut writer = request.material_writer(b"consumer-secret".len())?;
            writer.as_mut_bytes().copy_from_slice(b"consumer-secret");
            writer.finish()
        })
    }
}

fn compile_identity_surface() {
    let audience = IdentityAudience::new("consumer.identity").expect("audience is valid");
    let principal = PrincipalId::new("consumer").expect("principal is valid");
    let bearer = SensitiveBearer::new(b"consumer-identity-token-0000000000")
        .expect("bearer satisfies the shared grammar");
    let key = IdentityFingerprintKey::generate().expect("operating-system randomness is available");
    let resolver = StaticResolverBuilder::new(
        AuthorityId::new("consumer-authority").expect("authority is valid"),
        audience.clone(),
        &key,
    )
    .principals(vec![StaticPrincipal {
        id: principal.clone(),
        kind: PrincipalKind::ServiceAccount,
    }])
    .tokens(vec![StaticToken {
        id: TokenId::new("consumer-token").expect("token id is valid"),
        principal: principal.clone(),
        bearer,
    }])
    .build()
    .expect("static resolver is valid");
    let configured_identity = resolver
        .identity_for_principal(&principal)
        .expect("static resolver exposes complete checked principal facts");
    assert_eq!(configured_identity.principal().id(), &principal);
    let identity = block_on(
        resolver.resolve(
            SensitiveBearer::new(b"consumer-identity-token-0000000000")
                .expect("bearer satisfies the shared grammar"),
            &audience,
            Instant::now() + Duration::from_secs(1),
            &NeverCancelled,
        ),
    )
    .expect("static resolver recognizes the bearer");
    let context = IdentityContext::Authenticated(identity);
    let attribution = IdentityAttribution::from(&context);
    assert_eq!(attribution.state(), IdentityState::Authenticated);
    assert_eq!(
        attribution
            .principal()
            .expect("authenticated attribution has a principal")
            .kind(),
        PrincipalKind::ServiceAccount
    );
    assert_eq!(
        IdentityAttribution::from(&IdentityContext::Disabled).state(),
        IdentityState::Disabled
    );
    assert_eq!(
        IdentityAttribution::from(&IdentityContext::Anonymous).state(),
        IdentityState::Anonymous
    );
    assert!(
        !identity_binding(&context)
            .expect("identity binding is representable")
            .as_bytes()
            .is_empty()
    );
    drop(IdentityPresentation::Anonymous);
    compile_dynamic_identity_surface(&resolver, &context);
}

/// Product-owned facts that only this consumer understands.
struct ConsumerFacts {
    label: &'static str,
}

fn consumer_facts(context: &IdentityContext) -> Option<&'static str> {
    context
        .authenticated()?
        .attachment()?
        .downcast_ref::<ConsumerFacts>()
        .map(|facts| facts.label)
}

fn compile_dynamic_identity_surface(
    resolver: &access_identity::StaticResolver,
    static_context: &IdentityContext,
) {
    let authority = AuthorityId::new("consumer-authority").expect("authority is valid");
    let limits = DynamicIdentityLimits::new(authority.clone(), 16, 2, 16)
        .expect("declared ceilings are within the shared bounds");
    let mint = |principal: &str, groups: &[&str], stamp: [u8; 32], label: &'static str| {
        AuthenticatedIdentity::dynamic(
            PrincipalRef::new(
                authority.clone(),
                PrincipalId::new(principal).expect("principal is valid"),
                PrincipalKind::User,
            ),
            groups
                .iter()
                .map(|group| {
                    GroupRef::new(
                        authority.clone(),
                        GroupId::new(*group).expect("group is valid"),
                    )
                })
                .collect(),
            None,
            IdentityStamp::new(stamp),
            Some(IdentityAttachment::new(Arc::new(ConsumerFacts { label }))),
            &limits,
        )
    };

    // Identities that differ only in their product stamp are distinct, and
    // neither is interchangeable with a resolver-generation identity.
    let first = mint("consumer", &["engineering"], [1; 32], "first")
        .expect("dynamic identity is within its declared ceilings");
    let second = mint("consumer", &["engineering"], [2; 32], "second")
        .expect("dynamic identity is within its declared ceilings");
    assert!(first.resolver_generation().is_none());
    assert!(
        static_context
            .authenticated()
            .and_then(AuthenticatedIdentity::resolver_generation)
            .is_some_and(|generation| generation.same_generation(resolver.generation()))
    );
    assert_ne!(first, second);
    let first_context = IdentityContext::Authenticated(first.clone());
    let second_context = IdentityContext::Authenticated(second);
    let binding =
        |context: &IdentityContext| identity_binding(context).expect("binding is representable");
    assert_ne!(binding(&first_context), binding(&second_context));
    assert_ne!(binding(&first_context), binding(static_context));

    // The attachment follows the checked facts through admission and is
    // absent from diagnostics and from the processor projection.
    let admitted = AdmittedIdentity::authenticated(first, Arc::new(NeverCancelled));
    assert_eq!(consumer_facts(admitted.context()), Some("first"));
    let (admitted_context, retirement) = admitted.into_parts();
    assert!(retirement.is_some_and(|retirement| !retirement.is_cancelled()));
    assert_eq!(consumer_facts(&admitted_context), Some("first"));
    assert_eq!(consumer_facts(&second_context), Some("second"));
    assert_eq!(consumer_facts(static_context), None);
    assert!(!format!("{admitted_context:?}").contains("attachment"));
    let ProviderIdentityProjection::Authenticated { principal, groups } =
        ProviderIdentityProjection::from(&admitted_context)
    else {
        panic!("authenticated projection expected");
    };
    assert_eq!(principal.id.as_str(), "consumer");
    assert_eq!(groups.len(), 1);

    // Declared ceilings bound every dynamic identity and size the processor
    // identity projection together with the static catalog.
    assert_eq!(
        mint("consumer-identity", &[], [3; 32], "oversized").err(),
        Some(IdentityError::LimitExceeded)
    );
    assert_eq!(
        mint("consumer", &["a", "b", "c"], [3; 32], "oversized").err(),
        Some(IdentityError::LimitExceeded)
    );
    let catalog = resolver.resource_projection();
    let combined = catalog.with_dynamic_identities(&limits);
    assert_eq!(
        combined.max_provider_projection_bytes,
        catalog
            .max_provider_projection_bytes
            .max(limits.max_provider_projection_bytes())
    );
    assert_eq!(combined.retained_bytes, catalog.retained_bytes);
}

fn decode_hex(value: &str) -> Vec<u8> {
    let pairs = value.as_bytes().chunks_exact(2);
    assert!(pairs.remainder().is_empty(), "fixture hex must have pairs");
    pairs
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("fixture hex is ASCII");
            u8::from_str_radix(pair, 16).expect("fixture hex is canonical")
        })
        .collect()
}

fn frame_fixture_kind(name: &str) -> FrameKind {
    match name {
        "request" => FrameKind::Request,
        "response" => FrameKind::Response,
        _ => panic!("unknown TFRM fixture kind"),
    }
}

fn frame_fixture_error(name: &str) -> FrameError {
    match name {
        "wrong_magic" => FrameError::WrongMagic,
        "wrong_version" => FrameError::WrongVersion,
        "wrong_kind" => FrameError::WrongKind,
        "empty_body" => FrameError::EmptyBody,
        "body_too_large" => FrameError::BodyTooLarge,
        "early_eof" => FrameError::EarlyEof,
        "trailing_data" => FrameError::TrailingData,
        _ => panic!("unknown TFRM fixture error category"),
    }
}

fn frame_fixture_protocol(limit: usize) -> FrameProtocol {
    let limit = FrameBodyLimit::new(limit).expect("fixture limit is valid");
    FrameProtocol::new(*b"TFRM", 1, limit, limit)
}

fn frame_fixture_wire(protocol: FrameProtocol, kind: FrameKind, body: &[u8]) -> Vec<u8> {
    let header = protocol
        .header(kind, body.len())
        .expect("fixture body fits its protocol");
    let encoded_header = header.encode(protocol);
    let mut wire = Vec::with_capacity(encoded_header.len() + body.len());
    wire.extend_from_slice(&encoded_header);
    wire.extend_from_slice(body);
    wire
}

struct FixtureTransport {
    readable: Vec<u8>,
    read_offset: usize,
    written: Arc<Mutex<Vec<u8>>>,
}

impl FixtureTransport {
    fn new(readable: Vec<u8>) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                readable,
                read_offset: 0,
                written: Arc::clone(&written),
            },
            written,
        )
    }
}

impl AsyncRead for FixtureTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let available = &this.readable[this.read_offset..];
        let copied = available.len().min(buffer.remaining());
        buffer.put_slice(&available[..copied]);
        this.read_offset += copied;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FixtureTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written
            .lock()
            .expect("fixture write capture is not poisoned")
            .extend_from_slice(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn verify_language_neutral_access_fixtures() {
    let adapter = load_adapter_parity_fixture().expect("adapter parity fixture is checked");
    let awaf = load_awaf_vector_suite().expect("AWAF fixture suite is checked");
    let tls = load_tls_pki_fixture().expect("TLS PKI fixture is checked");
    assert_eq!(adapter.contract_version(), ADAPTER_PARITY_CONTRACT_VERSION);
    assert_eq!(awaf.wire_versions(), &AWAF_WIRE_VERSIONS);
    assert_eq!(tls.contract_version(), TLS_PKI_FIXTURE_CONTRACT_VERSION);
    assert_eq!(ACCESS_FLOW_TLS_ALPN_V1, b"aw-access-flow/1");
    assert_eq!(ACCESS_FLOW_TLS_ALPN_V2, b"aw-access-flow/2");
    assert_eq!(tls.trust().resource_projection().anchor_count(), 1);
    assert_eq!(
        tls.server_identity()
            .certificate_chain()
            .certificate_count(),
        1
    );
    let (server_name, trust, identity) = tls.into_parts();
    let endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse("127.0.0.1:7443")
            .expect("fixture connection address is checked"),
        server_name,
        trust,
    );
    assert_eq!(endpoint.address().port().get(), 7443);
    assert!(identity.private_key_bytes() > 0);
    let _ = TlsAccessFlowClientLimits::default();
    let per_source = TlsAccessFlowPerSourceLimits::new(8, 4, 8, 4096)
        .expect("fixture per-source limits are checked");
    let server_limits = TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, Some(per_source))
        .expect("fixture server limits are checked");
    assert_eq!(server_limits.per_source(), Some(per_source));
    assert_eq!(
        TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, None)
            .expect("fixture global-only server limits are checked")
            .per_source(),
        None
    );
    let _ = TlsAccessFlowHandshakeTimeout::new(Duration::from_secs(5))
        .expect("fixture handshake timeout is checked");
    assert_eq!(
        adapter
            .required_awaf_vectors()
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>(),
        awaf.vectors()
            .iter()
            .map(access_flow_conformance::AwafVector::name)
            .collect::<Vec<_>>()
    );
    for vector in awaf.vectors() {
        let decoded =
            AccessFlowPreface::decode_exact(vector.wire(), vector.allowed_destination_ports())
                .expect("published valid AWAF vector decodes");
        if vector.wire_version() == AccessFlowWireVersion::Two {
            decoded.expose_encoded(|encoded| assert_eq!(encoded, vector.wire()));
        }
        assert_eq!(decoded.destination(), vector.destination());
        assert_eq!(decoded.wire_version(), vector.wire_version());
        assert_eq!(decoded.execution_context(), vector.execution_context());
    }
    for vector in awaf.invalid_vectors() {
        let error =
            AccessFlowPreface::decode_exact(vector.wire(), vector.allowed_destination_ports())
                .err()
                .expect("published invalid AWAF vector is rejected");
        assert_eq!(error, vector.expected_error());
    }

    let expected = adapter.relay_plan();
    assert_eq!(expected.presentation(), FixturePresentationKind::Disabled);
    let routes = expected
        .routes()
        .iter()
        .map(|route| {
            let path = match route.transport() {
                NormalizedAccessFlowTransport::Unix { path } => path.clone(),
            };
            let endpoint = UnixAccessFlowEndpoint::new(path);
            AccessFlowRoute::new(
                route.name().clone(),
                route.listen(),
                route.allowed_destination_ports().clone(),
                endpoint,
            )
            .expect("consumer route reconstructed from checked fixture")
        })
        .collect();
    let relay_plan = AccessFlowRelayPlan::new(
        routes,
        IdentityPresentation::Disabled,
        expected.execution_context().cloned(),
        expected.setup_timeout(),
        expected.max_connections(),
        expected.copy_buffer_bytes_per_direction(),
    )
    .expect("consumer relay plan reconstructed from checked fixture");
    let projected = project_relay_plan(&relay_plan, expected.drain_timeout(), |endpoint| {
        NormalizedAccessFlowTransport::Unix {
            path: endpoint.path().clone(),
        }
    });
    assert_eq!(&projected, expected);

    let framing: serde_json::Value =
        serde_json::from_str(include_str!("../../../access-rpc-framing/vectors.json"))
            .expect("TFRM fixture document is valid JSON");
    assert_eq!(framing["fixture_protocol"], "TFRM");
    assert_eq!(framing["wire_version"], 1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("fixture runtime builds");
    runtime.block_on(async {
        let vectors = framing["vectors"]
            .as_array()
            .expect("TFRM valid vectors are an array");
        let probe_body = FrameBody::new(vec![b'x']).expect("TFRM probe body is valid");
        for vector in vectors {
            let wire = decode_hex(vector["hex"].as_str().expect("TFRM hex is a string"));
            let kind = frame_fixture_kind(
                vector["expected_kind"]
                    .as_str()
                    .expect("TFRM expected kind is a string"),
            );
            let body = FrameBody::new(decode_hex(
                vector["expected_body_hex"]
                    .as_str()
                    .expect("TFRM expected body is hex"),
            ))
            .expect("TFRM fixture body is valid");
            let limit = usize::try_from(
                vector["max_body_bytes"]
                    .as_u64()
                    .expect("TFRM limit is unsigned"),
            )
            .expect("TFRM limit fits usize");
            let protocol = frame_fixture_protocol(limit);

            match kind {
                FrameKind::Request => {
                    let probe_response =
                        frame_fixture_wire(protocol, FrameKind::Response, probe_body.as_bytes());
                    let (transport, captured) = FixtureTransport::new(probe_response);
                    client_exchange(
                        transport,
                        protocol,
                        &body,
                        Instant::now() + Duration::from_secs(2),
                        &NeverCancelled,
                    )
                    .await
                    .expect("TFRM request fixture encodes");
                    assert_eq!(
                        *captured
                            .lock()
                            .expect("fixture request capture is not poisoned"),
                        wire
                    );

                    let (transport, _) = FixtureTransport::new(wire);
                    let decoded = receive_request(
                        transport,
                        protocol,
                        Instant::now() + Duration::from_secs(2),
                        &NeverCancelled,
                    )
                    .await
                    .expect("TFRM request fixture decodes");
                    assert_eq!(decoded.body(), &body);
                }
                FrameKind::Response => {
                    let (transport, _) = FixtureTransport::new(wire.clone());
                    let decoded = client_exchange(
                        transport,
                        protocol,
                        &probe_body,
                        Instant::now() + Duration::from_secs(2),
                        &NeverCancelled,
                    )
                    .await
                    .expect("TFRM response fixture decodes");
                    assert_eq!(decoded, body);

                    let probe_request =
                        frame_fixture_wire(protocol, FrameKind::Request, probe_body.as_bytes());
                    let (transport, captured) = FixtureTransport::new(probe_request);
                    receive_request(
                        transport,
                        protocol,
                        Instant::now() + Duration::from_secs(2),
                        &NeverCancelled,
                    )
                    .await
                    .expect("TFRM probe request decodes")
                    .respond(&body)
                    .await
                    .expect("TFRM response fixture encodes");
                    assert_eq!(
                        *captured
                            .lock()
                            .expect("fixture response capture is not poisoned"),
                        wire
                    );
                }
            }
        }

        for vector in framing["invalid_vectors"]
            .as_array()
            .expect("TFRM invalid vectors are an array")
        {
            let wire = decode_hex(vector["hex"].as_str().expect("TFRM hex is a string"));
            let kind = frame_fixture_kind(
                vector["expected_kind"]
                    .as_str()
                    .expect("TFRM expected kind is a string"),
            );
            let limit = usize::try_from(
                vector["max_body_bytes"]
                    .as_u64()
                    .expect("TFRM limit is unsigned"),
            )
            .expect("TFRM limit fits usize");
            let protocol = frame_fixture_protocol(limit);
            let expected = frame_fixture_error(
                vector["expected_error"]
                    .as_str()
                    .expect("TFRM expected error is a string"),
            );
            let error = match kind {
                FrameKind::Request => {
                    let (transport, _) = FixtureTransport::new(wire);
                    match receive_request(
                        transport,
                        protocol,
                        Instant::now() + Duration::from_secs(2),
                        &NeverCancelled,
                    )
                    .await
                    {
                        Ok(_) => panic!("TFRM invalid request vector was accepted"),
                        Err(error) => error,
                    }
                }
                FrameKind::Response => {
                    let (transport, _) = FixtureTransport::new(wire);
                    match client_exchange(
                        transport,
                        protocol,
                        &probe_body,
                        Instant::now() + Duration::from_secs(2),
                        &NeverCancelled,
                    )
                    .await
                    {
                        Ok(_) => panic!("TFRM invalid response vector was accepted"),
                        Err(error) => {
                            assert!(
                                error.request_may_have_been_written(),
                                "response-phase failure must prohibit automatic retry"
                            );
                            error.error()
                        }
                    }
                }
            };
            assert_eq!(error, expected);
        }
    });
}

fn fixture_tls_configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>, String) {
    let document: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../crates/access-flow-conformance/data/tls-pki-v1.json"
    ))
    .expect("TLS PKI fixture document is valid JSON");
    assert_eq!(document["alpn"], "aw-access-flow/2");

    let decode = |value: &serde_json::Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().expect("TLS PKI material is a string"))
            .expect("TLS PKI material is valid base64")
    };
    let certificate_chain = document["certificate_chain_der_base64"]
        .as_array()
        .expect("TLS certificate chain is an array")
        .iter()
        .map(|value| CertificateDer::from(decode(value)))
        .collect::<Vec<_>>();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode(
        &document["private_key_der_base64"],
    )));
    let mut roots = rustls::RootCertStore::empty();
    for anchor in document["trust_anchors_der_base64"]
        .as_array()
        .expect("TLS trust anchors are an array")
    {
        roots
            .add(CertificateDer::from(decode(anchor)))
            .expect("TLS trust anchor is a valid WebPKI certificate");
    }

    let mut server_config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certificate_chain, private_key)
            .expect("TLS server fixture identity is valid");
    server_config.alpn_protocols = vec![
        ACCESS_FLOW_TLS_ALPN_V2.to_vec(),
        ACCESS_FLOW_TLS_ALPN_V1.to_vec(),
    ];

    let mut client_config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_config.alpn_protocols = vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()];

    (
        Arc::new(client_config),
        Arc::new(server_config),
        document["server_name"]
            .as_str()
            .expect("TLS server name is a string")
            .to_owned(),
    )
}

fn assert_negotiated_access_flow_tls(connection: &rustls::ConnectionCommon<impl rustls::SideData>) {
    assert_eq!(
        connection.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(connection.alpn_protocol(), Some(ACCESS_FLOW_TLS_ALPN_V2));
}

struct ConsumerTlsAdmission;

impl AccessFlowAdmission<TlsAccessFlowServerChannel> for ConsumerTlsAdmission {
    type Facts = ();
    type Error = Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, TlsAccessFlowServerChannel>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        assert!(
            input.channel_facts.mark_admitted(),
            "first admission releases pre-application capacity"
        );
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new((), execution_context)) })
    }
}

async fn verify_public_tls_adapter_round_trip() {
    const CLIENT_MESSAGE: &[u8] = b"public-adapter-client";
    const SERVER_MESSAGE: &[u8] = b"public-adapter-server";

    let socket = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("consumer binds the product-owned TCP listener");
    let address = socket
        .local_addr()
        .expect("consumer reads the bound TCP address");
    let listener = Arc::new(tokio::sync::Mutex::new(
        TlsAccessFlowTcpListener::from_std(socket)
            .expect("public TLS adapter adopts the prebound listener"),
    ));

    let fixture = load_tls_pki_fixture().expect("public adapter fixture is checked");
    let (server_name, trust, server_identity) = fixture.into_parts();
    let endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string())
            .expect("public adapter address is checked"),
        server_name,
        trust,
    )
    .activate()
    .expect("public adapter client endpoint activates");
    let adapter = TlsAccessFlowServerAdapter::new(
        server_identity,
        TlsAccessFlowHandshakeTimeout::new(Duration::from_secs(2))
            .expect("public adapter handshake timeout is checked"),
        TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, None)
            .expect("public adapter server limits are checked"),
    )
    .expect("public adapter server policy activates");
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let destination = AccessFlowDestination::new(Ipv4Addr::new(192, 0, 2, 10), 80)
        .expect("public adapter destination is checked");

    let server = {
        let adapter = adapter.clone();
        let listener = Arc::clone(&listener);
        tokio::spawn(async move {
            let handshake = {
                let mut listener = listener.lock().await;
                adapter.accept(&mut listener, &NeverCancelled).await
            }
            .expect("public adapter admits a TLS handshake");
            let channel = handshake
                .establish(&NeverCancelled)
                .await
                .expect("public adapter accepts TLS");
            let acceptor = AccessFlowAcceptor::new(
                AccessFlowAllowedPresentations::new(true, false, false)
                    .expect("disabled-only presentation set is nonempty"),
                access_flow::AccessFlowPortPolicy::only([
                    NonZeroU16::new(80).expect("destination port is nonzero")
                ])
                .expect("nonempty destination ports"),
            );
            let accepted = acceptor
                .accept(
                    channel,
                    Instant::now() + Duration::from_secs(2),
                    &NeverCancelled,
                    &ConsumerTlsAdmission,
                )
                .await
                .expect("public adapter admits AWAF");
            assert_eq!(
                accepted.channel_peer().channel_facts().version(),
                TlsAccessFlowVersion::Tls13
            );
            assert_eq!(
                accepted.channel_peer().peer_ip(),
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            );
            assert_eq!(
                accepted.channel_peer().channel_facts().alpn(),
                ACCESS_FLOW_TLS_ALPN_V2
            );
            assert_eq!(
                accepted.channel_peer().channel_facts().wire_version(),
                AccessFlowWireVersion::Two
            );
            assert_eq!(
                accepted.ingress_origin(),
                AccessFlowIngressOrigin::RemoteAccessFlow
            );
            assert_eq!(accepted.destination(), destination);
            let mut parts = accepted.into_parts();
            let mut request = [0_u8; CLIENT_MESSAGE.len()];
            parts
                .io
                .read_exact(&mut request)
                .await
                .expect("public adapter server reads application bytes");
            assert_eq!(&request, CLIENT_MESSAGE);
            parts
                .io
                .write_all(SERVER_MESSAGE)
                .await
                .expect("public adapter server writes application bytes");
            parts
                .io
                .shutdown()
                .await
                .expect("public adapter server emits close-notify");
        })
    };

    let mut client = connector
        .connect(
            &endpoint,
            AccessFlowConnectContext::new(Instant::now() + Duration::from_secs(2), &NeverCancelled),
        )
        .await
        .expect("public adapter client authenticates the server");
    assert_eq!(
        client.channel_facts().version(),
        TlsAccessFlowVersion::Tls13
    );
    assert_eq!(client.channel_facts().alpn(), ACCESS_FLOW_TLS_ALPN_V2);
    assert_eq!(
        client.channel_facts().wire_version(),
        AccessFlowWireVersion::Two
    );
    write_access_flow_preface(
        &mut client,
        destination,
        &IdentityPresentation::Disabled,
        None,
    )
    .await
    .expect("public adapter writes unchanged AWAF");
    client
        .write_all(CLIENT_MESSAGE)
        .await
        .expect("public adapter client writes application bytes");
    let mut response = [0_u8; SERVER_MESSAGE.len()];
    client
        .read_exact(&mut response)
        .await
        .expect("public adapter client reads application bytes");
    assert_eq!(&response, SERVER_MESSAGE);
    client
        .shutdown()
        .await
        .expect("public adapter client emits close-notify");
    server.await.expect("public adapter server task completes");

    let fixture = load_tls_pki_fixture().expect("negative public adapter fixture is checked");
    let (_, trust, _) = fixture.into_parts();
    let wrong_name = "wrong.access-flow.test";
    let rejected_endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string())
            .expect("negative public adapter address is checked"),
        access_flow_tls::TlsAccessFlowServerName::parse(wrong_name)
            .expect("negative public adapter server name is checked"),
        trust,
    )
    .activate()
    .expect("negative public adapter endpoint activates");
    let rejecting_server = {
        let adapter = adapter.clone();
        let listener = Arc::clone(&listener);
        tokio::spawn(async move {
            let handshake = {
                let mut listener = listener.lock().await;
                adapter.accept(&mut listener, &NeverCancelled).await
            }?;
            handshake.establish(&NeverCancelled).await
        })
    };
    let error = connector
        .connect(
            &rejected_endpoint,
            AccessFlowConnectContext::new(Instant::now() + Duration::from_secs(2), &NeverCancelled),
        )
        .await
        .expect_err("public adapter rejects the wrong verification name");
    assert_eq!(error, AccessFlowChannelFailure::TlsAuthentication);
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(wrong_name));
    assert_eq!(
        rendered,
        "TlsAuthentication access flow channel TLS authentication failed"
    );
    let _ = rejecting_server
        .await
        .expect("negative public adapter server task completes");
}

async fn verify_tls_pki_round_trip(
    client_config: Arc<rustls::ClientConfig>,
    server_config: Arc<rustls::ServerConfig>,
    server_name: String,
) {
    const CLIENT_MESSAGE: &[u8] = b"consumer-to-proxy";
    const SERVER_MESSAGE: &[u8] = b"proxy-to-consumer";

    let (client_io, server_io) = tokio::io::duplex(4 * 1024);
    let server = tokio::spawn(async move {
        let mut stream = TlsAcceptor::from(server_config)
            .accept(server_io)
            .await
            .expect("fixture server completes the TLS handshake");
        assert_negotiated_access_flow_tls(stream.get_ref().1);

        let mut request = [0_u8; CLIENT_MESSAGE.len()];
        stream
            .read_exact(&mut request)
            .await
            .expect("fixture server reads the client message");
        assert_eq!(&request, CLIENT_MESSAGE);
        stream
            .write_all(SERVER_MESSAGE)
            .await
            .expect("fixture server writes the response");
        stream
            .flush()
            .await
            .expect("fixture server flushes the response");
    });

    let server_name =
        ServerName::try_from(server_name).expect("fixture server name is a valid DNS name");
    let mut stream = TlsConnector::from(client_config)
        .connect(server_name, client_io)
        .await
        .expect("fixture client verifies the server identity");
    assert_negotiated_access_flow_tls(stream.get_ref().1);
    stream
        .write_all(CLIENT_MESSAGE)
        .await
        .expect("fixture client writes its message");
    stream
        .flush()
        .await
        .expect("fixture client flushes its message");
    let mut response = [0_u8; SERVER_MESSAGE.len()];
    stream
        .read_exact(&mut response)
        .await
        .expect("fixture client reads the server response");
    assert_eq!(&response, SERVER_MESSAGE);
    server.await.expect("fixture TLS server task completes");
}

async fn verify_tls_pki_rejects_wrong_server_name(
    client_config: Arc<rustls::ClientConfig>,
    server_config: Arc<rustls::ServerConfig>,
) {
    let (client_io, server_io) = tokio::io::duplex(4 * 1024);
    let server =
        tokio::spawn(async move { TlsAcceptor::from(server_config).accept(server_io).await });
    let wrong_server_name =
        ServerName::try_from("wrong.access-flow.test").expect("negative server name is valid");
    let client_result = TlsConnector::from(client_config)
        .connect(wrong_server_name, client_io)
        .await;
    assert!(
        client_result.is_err(),
        "fixture certificate must not verify for a different server name"
    );
    assert!(
        server
            .await
            .expect("negative TLS server task completes")
            .is_err(),
        "server observes the client's certificate verification alert"
    );
}

fn verify_tls_pki_interoperability() {
    let (client_config, server_config, server_name) = fixture_tls_configs();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("TLS fixture runtime builds");
    runtime.block_on(async {
        verify_tls_pki_round_trip(
            Arc::clone(&client_config),
            Arc::clone(&server_config),
            server_name,
        )
        .await;
        verify_tls_pki_rejects_wrong_server_name(client_config, server_config).await;
        verify_public_tls_adapter_round_trip().await;
    });
}

fn compile_access_transport_surfaces() {
    let destination = AccessFlowDestination::new(Ipv4Addr::LOCALHOST, 8080)
        .expect("destination is structurally valid");
    let execution_context = ExecutionContext::new("consumer").expect("context is canonical");
    let preface = AccessFlowPreface::new(
        destination,
        IdentityPresentation::Anonymous,
        Some(execution_context.clone()),
    );
    preface.expose_encoded(|wire| {
        let ports = access_flow::AccessFlowPortPolicy::only([destination.port()])
            .expect("nonempty destination ports");
        let decoded =
            AccessFlowPreface::decode_exact(wire, &ports).expect("encoded preface decodes exactly");
        assert_eq!(decoded.destination(), destination);
    });

    let limit = FrameBodyLimit::new(1024).expect("frame limit is positive");
    let protocol = FrameProtocol::new(*b"TFRM", 1, limit, limit);
    let body = FrameBody::new(b"consumer-request".to_vec()).expect("body is nonempty");
    let header = protocol
        .header(FrameKind::Request, body.len())
        .expect("body fits the request limit");
    assert_eq!(
        protocol
            .decode_header(FrameKind::Request, header.encode(protocol))
            .expect("header round trips")
            .body_len(),
        u32::try_from(body.len()).expect("body length fits")
    );

    let endpoint = UnixAccessFlowEndpoint::new(
        NormalizedUnixSocketPath::new("/run/access-flow/consumer.sock")
            .expect("Unix path is normalized"),
    );
    endpoint
        .validate_for(UnixExecutionTarget::Linux)
        .expect("path fits the declared Linux ABI");
    assert_eq!(
        UnixSocketMode::parse("0600")
            .expect("socket mode is canonical")
            .get(),
        0o600
    );
    let route = AccessFlowRoute::new(
        AccessFlowRouteName::new("consumer").expect("route name is valid"),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3128),
        access_flow::AccessFlowPortPolicy::only([
            NonZeroU16::new(80).expect("destination port is nonzero")
        ])
        .expect("nonempty destination ports"),
        endpoint,
    )
    .expect("relay route is valid");
    let plan = AccessFlowRelayPlan::new(
        vec![route],
        IdentityPresentation::Disabled,
        Some(execution_context),
        Duration::from_secs(2),
        NonZeroUsize::new(4).expect("connection bound is nonzero"),
        NonZeroUsize::new(16 * 1024).expect("buffer bound is nonzero"),
    )
    .expect("relay plan is valid");
    let relay = AccessFlowRelay::new(
        plan,
        UnixAccessFlowConnector::new(),
        Arc::new(NoopAccessFlowRelayObserver),
        AccessFlowRelayResourceBudget {
            descriptors: 64,
            memory_bytes: 4 * 1024 * 1024,
        },
    )
    .expect("relay fits the caller-owned budget");
    assert_eq!(relay.resource_projection().listener_descriptors, 1);
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn compile_http1_parser_surface() {
    let mut store =
        http_access_runtime::http1::ParserStore::try_new().expect("HTTP/1 parser store allocates");
    let wire =
        b"POST /callback HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    store.writable()[..wire.len()].copy_from_slice(wire);
    store
        .commit_written(wire.len())
        .expect("written parser bytes fit");
    let http_access_runtime::http1::HeadParse::Complete(head) =
        http_access_runtime::http1::parse_request_head(&mut store).expect("request head is valid")
    else {
        panic!("request head is complete");
    };
    assert_eq!(
        head.method(),
        http_access_runtime::http1::RequestMethod::Post
    );
    assert_eq!(head.target().as_bytes(), b"/callback");
    assert_eq!(
        head.content_type(),
        http_access_runtime::http1::ContentType::ApplicationJson
    );
    let _ = (
        head.content_encoding_present(),
        head.expect_present(),
        head.connection_close(),
        head.framing(),
    );

    let mut framer = http_access_runtime::http1::BodyFramer::new(head.framing());
    let progress = framer
        .process_up_to(&mut store, true, 2, |_| Ok::<_, io::Error>(()))
        .expect("entity framing is valid");
    assert_eq!(progress, http_access_runtime::http1::BodyProgress::Complete);
    assert_eq!(framer.entity_bytes(), 2);

    let mut response = http_access_runtime::http1::ParserStore::try_with_capacity(
        http_access_runtime::http1::PARSER_STORE_BYTES,
    )
    .expect("explicit parser capacity is valid");
    let response_wire = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    response.writable()[..response_wire.len()].copy_from_slice(response_wire);
    response
        .commit_written(response_wire.len())
        .expect("response parser bytes fit");
    let http_access_runtime::http1::HeadParse::Complete(head) =
        http_access_runtime::http1::parse_response_head(&mut response)
            .expect("response head is valid")
    else {
        panic!("response head is complete");
    };
    let _ = (head.status(), head.connection_close(), head.framing());
    let _ = (
        http_access_runtime::http1::MAX_CHUNK_LINE_BYTES,
        http_access_runtime::http1::MAX_FIELD_LINE_BYTES,
        http_access_runtime::http1::MAX_HEADER_FIELDS,
        http_access_runtime::http1::MAX_REQUEST_TARGET_BYTES,
    );
    let _: Option<http_access_runtime::http1::ParserStoreError> = None;
    let _: Option<http_access_runtime::http1::ParserStoreAllocationError> = None;
    let _: Option<http_access_runtime::http1::HeadError> = None;
    let _: Option<http_access_runtime::http1::FramingError> = None;
    let _: Option<http_access_runtime::http1::FramingProcessError<io::Error>> = None;
    response.wipe();
}

fn compile_generated_ca_surface(
    path: &Path,
    now_unix_seconds: i64,
) -> Result<MitmIdentityManager, GeneratedStorageError> {
    let root = PrivateStorageRoot::open_or_create(path)?;
    let authority = GeneratedCertificateAuthority::open_or_generate(root, now_unix_seconds)?;
    authority
        .into_identity_manager(MitmLimits::new(4)?)
        .map_err(GeneratedStorageError::Certificate)
}

#[allow(clippy::too_many_arguments)]
fn compile_listener_surface(
    socket: TcpListener,
    config: ListenerConfig,
    original_destination: Arc<dyn OriginalDestinationProvider>,
    local_address: Arc<dyn LocalAddressProvider>,
    failure_observer: Arc<dyn ListenerFailureObserver>,
    tls: ListenerTlsAcceptors,
    bearer_admission: Arc<dyn HttpIdentityAdmission>,
    request_factory: Arc<dyn StandaloneRequestFactory>,
    upgrade_runtime: Arc<UpgradeRuntime>,
) -> Result<ListenerRuntime, RuntimeError> {
    let listener = PreboundListener::new(config, PreboundListenerEndpoint::Tcp(socket))?;
    let bundle = PreboundListenerBundle::new(vec![listener])?;
    let services = ListenerServices::new(
        original_destination,
        local_address,
        failure_observer,
        tls,
        bearer_admission,
        request_factory,
        upgrade_runtime,
    );
    ListenerRuntime::start(bundle, services)
}

fn main() {
    compile_identity_surface();
    compile_processor_conformance_surface();
    compile_http_unit_gate_surface();
    verify_language_neutral_access_fixtures();
    verify_tls_pki_interoperability();
    compile_access_transport_surfaces();
    let _ = compile_generated_ca_surface;
    let _ = compile_listener_surface;
    let _ = compile_mitm_acceptors;
    let _ = compile_prepared_connect;
    let _ = compile_mitm_session_io;
    let _ = compile_upgrade_runtime_surface;
    let _ = compile_http1_parser_surface;
    let _capture: Arc<dyn UpgradeCaptureFactory> = Arc::new(ConsumerUpgradeCaptureFactory);

    let url = canonicalize_http_url("https://example.test/a%2Fb").expect("fixture URL is valid");
    let pattern =
        CompiledUrlPattern::compile("https://*.test/**").expect("fixture pattern is valid");
    assert!(pattern.is_match(&url));

    let facts = InterceptedRequestFacts::new(
        IngressMode::ConnectMitmInner,
        HttpVersion::Http11,
        HttpMethod::new("GET").expect("fixture method is valid"),
        url,
        Vec::new(),
        BodyMetadata::new(BodyFraming::None),
        None,
    )
    .expect("fixture facts are coherent");
    assert_eq!(facts.method().as_str(), "GET");

    let identity_binding =
        identity_binding(&IdentityContext::Disabled).expect("identity binding is canonical");
    let request_binding = RequestBinding::compute(RequestBindingInput {
        facts: &facts,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        sensitive_header_presence: &[],
        revision: 1,
        body_representation: BodyRepresentation::PreservedContentCoded,
        body_observation: BodyObservation::unobserved(),
        identity_binding: &identity_binding,
        execution_context: None,
        asserted_subject: None,
        request_trailers_declared: false,
    })
    .expect("request binding inputs are canonical");

    let identity = SnapshotIdentity::new();
    let generation = PolicyGeneration::new(1).expect("generation is nonzero");
    let policy = TrafficPolicySnapshot::<()>::new(
        generation,
        identity.clone(),
        DefaultDecision::Allow,
        Vec::new(),
        Vec::new(),
    )
    .expect("empty policy is valid");
    let header_facts = PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new())
        .expect("header partition is canonical");
    let evaluation_input = EvaluationInput::new(
        &facts,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        &header_facts,
        1,
        BodyRepresentation::PreservedContentCoded,
        BodyObservation::unobserved(),
        &IdentityContext::Disabled,
        None,
        None,
        false,
    )
    .expect("evaluation input is bound atomically");
    assert_eq!(evaluation_input.request_binding(), request_binding);
    let evaluation = policy
        .evaluate(&evaluation_input)
        .expect("evaluation inputs are canonical");
    assert!(matches!(
        evaluation,
        PolicyEvaluation::Allow {
            effects: MatchedEffects::Empty,
            ..
        }
    ));

    let credential = CredentialRef::new(
        identity.clone(),
        StableId::new("consumer-credential").expect("identifier is valid"),
        1,
    )
    .expect("credential version is nonzero");
    let descriptor = CredentialDescriptor::new(
        credential.clone(),
        CredentialPurpose::Bearer,
        http_access_types::CredentialTransportRequirement::TlsRequired,
        CredentialProfile::StandaloneTrusted,
        CredentialLimits::new(64, 64).expect("credential limits are valid"),
    )
    .expect("credential descriptor is exact");
    let upstream_authority = http_access_types::DirectEndpointUpstreamAuthority::new(
        CanonicalHost::new("upstream.example").expect("upstream authority is canonical"),
    )
    .expect("upstream authority is a DNS host");
    let named_endpoint = http_access_types::NamedDirectConnectEndpoint::new(
        http_access_types::DirectEndpointId::new("consumer-backend").expect("endpoint ID is valid"),
        http_access_types::DirectConnectEndpoint::new(
            CanonicalHost::new("192.0.2.20").expect("physical host is canonical"),
            std::num::NonZeroU16::new(8443).expect("physical port is nonzero"),
        )
        .expect("physical endpoint is valid"),
        http_access_types::DirectEndpointTransport::Https,
        Some(upstream_authority),
    );
    assert_eq!(
        named_endpoint
            .upstream_authority()
            .expect("override is present")
            .host()
            .as_str(),
        "upstream.example"
    );
    assert_eq!(
        named_endpoint
            .effective_authority_host(facts.url())
            .as_str(),
        "upstream.example"
    );
    let scheme = HttpScheme::Https;
    let credential_plan = Arc::new(
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding,
            origin: CanonicalUrl::new(
                scheme,
                CanonicalAuthority::new(
                    scheme,
                    CanonicalHost::new("example.test").expect("host is canonical"),
                    443,
                )
                .expect("authority is canonical"),
                "/",
                None,
            )
            .expect("origin is canonical"),
            origin_protocol: http_access_types::HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                CanonicalHost::new("example.test").expect("host is canonical"),
                http_access_types::TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1_000, 1_000, 1_000, 1_000).expect("timeouts are bounded"),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                BodyLimits::new(1_024, 2_048, 4, 1, 512, 0, 0).expect("body limits are bounded"),
                TrailerPolicy::Deny,
            )
            .expect("request body policy is coherent"),
            response: ResponsePolicy::new(
                BodyLimits::new(1_024, 2_048, 4, 1, 512, 0, 0).expect("body limits are bounded"),
                1_000,
                RedirectPolicy::ReturnToCaller,
            )
            .expect("response policy is coherent"),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                generation,
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 0),
                None,
            ),
            credential_mutations: vec![CredentialMutation::bearer(
                credential.clone(),
                http_access_types::CredentialTransportRequirement::TlsRequired,
            )],
        })
        .expect("credential forwarding plan is exact"),
    );
    let buffers: Arc<dyn CredentialBufferContext> = Arc::new(ConsumerBuffers);
    let preparation = CredentialProgram::prepare(
        CredentialRequestSession::new(
            Arc::clone(&credential_plan),
            CredentialProfile::StandaloneTrusted,
        ),
        vec![descriptor],
        buffers,
    )
    .expect("independent credential program projects");
    let shared_peak = preparation.projection().simultaneous_peak_bytes();
    let program = preparation
        .admit(shared_peak)
        .expect("independent credential program admits");
    let rendered = block_on(program.execute(&ConsumerResolver, &NeverCancelled))
        .expect("independent resolver renders once");
    let value = rendered
        .into_transport_for(&credential_plan, CredentialProfile::StandaloneTrusted)
        .expect("transport handoff bindings match")
        .next()
        .expect("one rendered credential")
        .into_parts()
        .1;
    assert_eq!(&value[..], b"Bearer consumer-secret");

    let registries = SnapshotRegistries::new(&identity, &[credential], &[], &[])
        .expect("registries share one identity");
    let lease = SnapshotLease::new(http_access_runtime::SnapshotLeaseInput {
        identity,
        generation,
        sensitive_headers: Vec::new(),
        registries,
        managed_network_policies: Vec::new(),
        tls_trust: Vec::new(),
        resource_limits: RuntimeResourceLimits::new(1024, 1024, 0)
            .expect("runtime pools are valid"),
        templates: Vec::new(),
        handles: Vec::new(),
    })
    .expect("empty runtime snapshot is valid");
    assert_eq!(lease.generation(), generation);

    let sensitive = SensitiveHeaderPolicy::new([], [], []).expect("fixed policy is bounded");
    assert!(
        sensitive
            .names()
            .iter()
            .any(|name| name.as_str() == "authorization")
    );
    let source =
        DecisionAuditSource::Local(DecisionReason::new(DecisionReasonCategory::Transport, 1));
    let request_id = StableId::new("consumer-observation").expect("identifier is valid");
    let audit_facts = DecisionAuditFacts::new(DecisionAuditFactsInput {
        request_id: &request_id,
        disposition: DecisionDisposition::Deny,
        method: Some(facts.method()),
        url: Some(facts.url()),
        peer_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        source: &source,
        identity_attribution: None,
        execution_context: None,
        sensitive_header_presence: &[],
    })
    .expect("decision facts are sanitized");
    struct Sink;
    impl ObservationSink for Sink {
        fn record(&mut self, _facts: &DecisionAuditFacts) {}
    }
    let max_fact_bytes = audit_facts.retained_bytes();
    let queue = ObservationQueue::new(
        1,
        max_fact_bytes,
        max_fact_bytes.checked_mul(2).expect("pool bound fits"),
        Box::new(Sink),
    )
    .expect("observation queue is bounded");
    assert_eq!(queue.try_submit(audit_facts), BestEffortAdmission::Accepted);

    let capture_policy = CaptureEventPolicy::new([CaptureEvent::RequestDenied])
        .expect("capture event policy is nonempty");
    assert!(capture_policy.captures(CaptureEvent::RequestDenied));

    let started = AuditEventBinding::from_wire(&"11".repeat(32)).expect("digest is canonical");
    let terminal = TerminalAuditEventBinding::compute(TerminalAuditEventBindingInput {
        started_event_binding: started,
        result: TerminalAuditResult::Completed,
    })
    .expect("terminal binding is canonical");
    assert_eq!(terminal.as_bytes().len(), 32);

    let redaction_identity = SnapshotIdentity::new();
    let redaction_id = StableId::new("consumer-redaction").expect("identifier is valid");
    let redaction_ref =
        http_access_types::RedactionRef::new(redaction_identity.clone(), redaction_id.clone(), 1)
            .expect("redaction reference is checked");
    let external_slot = ExternalLiteralSlot::new();
    let redaction_limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64)
        .expect("redaction limits are coherent");
    let prepared = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            redaction_id,
            http_access_redaction::ProfileRepresentation::Text,
            b"[REDACTED]".to_vec(),
            redaction_limits,
            vec![RedactionRuleSpec::new(
                vec![b"authored-marker".to_vec()],
                vec![external_slot.clone()],
                vec!["token-[0-9]+".to_owned()],
                RulePayloads::Text,
            )],
        )]),
        || false,
    )
    .expect("neutral redaction input prepares once");
    assert!(prepared.profile_projection(redaction_ref.id()).is_some());
    let redaction = RedactionSnapshot::activate(
        redaction_identity,
        1,
        prepared,
        vec![ExternalLiteralBinding::new(
            external_slot,
            SecretLiteral::new(b"external-marker".to_vec())
                .expect("external literal is exact and zeroizing"),
        )],
        || false,
    )
    .expect("redaction snapshot activates");
    assert_eq!(
        redaction.profile(&redaction_ref).unwrap().reference(),
        &redaction_ref
    );

    let url_suite = http_access_conformance::load_url_suite().expect("URL corpus is valid");
    let binding_suite =
        http_access_conformance::load_request_binding_suite().expect("binding corpus is valid");
    let redaction_suite =
        http_access_conformance::load_redaction_suite().expect("redaction corpus is valid");
    assert!(!url_suite.cases().is_empty());
    assert!(!binding_suite.cases().is_empty());
    assert!(!redaction_suite.cases().is_empty());
}
