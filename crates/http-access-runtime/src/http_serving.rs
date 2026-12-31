//! Private Hyper request dispatch for the shared standalone listener.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
#[cfg(test)]
use access_identity::AuthenticatedIdentity;
use access_identity::{IdentityAttribution, IdentityContext, PrincipalId, SensitiveBearer};
use base64::Engine as _;
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONNECTION, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, RETRY_AFTER,
    UPGRADE, WWW_AUTHENTICATE,
};
use http::{HeaderValue, Request, Response, StatusCode, Version};
use http_access_mitm::{MitmTlsAcceptor, MitmTlsError, MitmTlsSniFailurePhase, StaticTlsAcceptor};
use http_access_types::{
    BodyFraming, BodyMetadata, CanonicalHost, HttpMethod, HttpProtocol, HttpVersion,
};
use http_access_url::{AuthorityError, CanonicalConnectTarget};
use hyper::body::Incoming;
use hyper::service::Service;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

#[cfg(test)]
use crate::ForwardingCancellation;
use crate::concrete_http::authority::{
    AuthorityAdapterError, reconcile_connect_outer_request, reconcile_request,
};
use crate::concrete_http::facts::{body_metadata, validate_request_fact_shape};
use crate::concrete_http::headers::{
    sanitize_untrusted_connect_ingress_request_with_upgrade,
    sanitize_untrusted_ingress_request_with_upgrade,
};
use crate::connection_transport::{
    BoxedConnectionIo, ConnectionActivationError, ConnectionAuthority, ConnectionAuthorityEvidence,
    PreparedConnectTransport, SelectedConnection, activate_explicit_plaintext,
    activate_explicit_tls, activate_origin_plaintext, activate_origin_tls,
    activate_transparent_plaintext, activate_transparent_tls, prepare_connect_tls,
};
use crate::downstream_response::{
    DownstreamResponseBody, H1ResponseCancellation, empty_response, fixed_response,
    forwarded_response, local_response,
};
use crate::forwarding_executor::local_failure_response;
use crate::h2_stream_cancellation::{H2StreamCancellation, H2StreamExecutor, H2StreamTaskSet};
use crate::http_upgrade::{HttpUpgradeDispatch, HttpUpgradeError, dispatch_upgrade};
use crate::http1::{
    IngressValidationControl, IngressValidationTicket, MAX_HEADER_FIELDS, PARSER_STORE_BYTES,
    RequestDisposition, ValidatedIngressIo,
};
use crate::listener::{
    AcceptedSocket, ConnectionFacts, ConnectionFuture, ConnectionHandlerError, ConnectionRejection,
    ConnectionShutdown, Http1ConnectPolicy, HttpAccessConnectionRejectionPhase,
    HttpAccessConnectionRejectionReason, ListenerConfig, ListenerConnectionHandler, ListenerMode,
    ListenerTransport,
};
use crate::standalone_boundary::StandaloneIngressContext;
use crate::upgrade_runtime::{CommittedUpgrade, UpgradeTerminalCause};
use crate::{
    ForwardingError, HTTP_IDENTITY_TOKEN_HEADER, HttpAuthenticationAdmissionContext,
    HttpAuthenticationAdmissionDenial, HttpIdentityAdmission, HttpIdentityAdmissionError,
    HttpIdentityAdmissionInput, HttpIdentityLifetime, ListenerIdentityCarrier,
    ListenerIdentityContract, ListenerIdentityMode, PreparedStandaloneRequest, RuntimeError,
    SharedPrePolicyRejection, SharedPrePolicyRejectionContext, SharedRequestTargetRejection,
    SharedResourceAdmissionContext, SharedResourceAdmissionDenial, StandaloneForwarding,
    StandaloneIngress, StandaloneIngressBody, StandaloneIngressProjection,
    StandaloneRequestFactory, StandaloneTerminal, UpgradeRuntime,
};
use access_execution_context::ExecutionContext;

pub(crate) struct SharedConnectionHandler {
    http_bearer_admission: Arc<dyn HttpIdentityAdmission>,
    factory: Arc<dyn StandaloneRequestFactory>,
    upgrade_runtime: Arc<UpgradeRuntime>,
    static_tls: Option<Arc<StaticTlsAcceptor>>,
    explicit_http_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    explicit_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    transparent_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
}

// Immutable connection evidence is deliberately separate from an admitted
// identity. Ordinary requests combine their own credential with this evidence;
// successful admission drops it so CONNECT descendants inherit a final result.
#[derive(Clone)]
struct DirectHttpEvidence {
    peer_principal: Option<crate::HttpIngressPrincipal>,
}

#[derive(Clone)]
pub(crate) struct BoundIdentity {
    context: Arc<IdentityContext>,
    lifetime: HttpIdentityLifetime,
    direct_evidence: Option<DirectHttpEvidence>,
    identity_provenance: crate::HttpIdentityProvenance,
}

impl BoundIdentity {
    pub(crate) fn disabled() -> Self {
        Self {
            context: Arc::new(IdentityContext::Disabled),
            lifetime: HttpIdentityLifetime::unbounded(),
            direct_evidence: None,
            identity_provenance: crate::HttpIdentityProvenance::default(),
        }
    }

    fn anonymous() -> Self {
        Self {
            context: Arc::new(IdentityContext::Anonymous),
            lifetime: HttpIdentityLifetime::unbounded(),
            direct_evidence: None,
            identity_provenance: crate::HttpIdentityProvenance::default(),
        }
    }

    pub(crate) fn from_admitted(identity: access_identity::AdmittedIdentity) -> Option<Self> {
        Self::from_http_admitted(identity.into())
    }

    fn from_http_admitted(identity: crate::HttpIdentityAdmissionResult) -> Option<Self> {
        let (context, lifetime, identity_provenance) = identity.into_bound()?;
        Some(Self {
            context: Arc::new(context),
            lifetime,
            direct_evidence: None,
            identity_provenance,
        })
    }

    #[cfg(test)]
    pub(crate) fn context(&self) -> &IdentityContext {
        self.context.as_ref()
    }

    pub(crate) fn lifetime(&self) -> HttpIdentityLifetime {
        self.lifetime.clone()
    }

    #[cfg(test)]
    #[allow(clippy::needless_pass_by_value)]
    fn from_context_for_test(context: Arc<IdentityContext>) -> Self {
        match context.as_ref() {
            IdentityContext::Disabled => Self::disabled(),
            IdentityContext::Anonymous => Self::anonymous(),
            IdentityContext::Authenticated(identity) => {
                Self::from_admitted(access_identity::AdmittedIdentity::authenticated(
                    identity.clone(),
                    Arc::new(ForwardingCancellation::new()),
                ))
                .expect("authenticated test identity has a live retirement capability")
            }
        }
    }

    #[cfg(test)]
    fn as_ref(&self) -> &IdentityContext {
        self.context.as_ref()
    }
}

#[cfg(test)]
impl std::fmt::Debug for BoundIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.context.fmt(formatter)
    }
}

#[cfg(test)]
impl PartialEq for BoundIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context
    }
}

#[cfg(test)]
impl Eq for BoundIdentity {}

struct IdentityResponseGuard(tokio::task::JoinHandle<()>);

impl IdentityResponseGuard {
    fn new(
        lifetime: HttpIdentityLifetime,
        close: Option<Arc<ConnectionClose>>,
        stream: Option<H2StreamCancellation>,
        response: Option<H1ResponseCancellation>,
    ) -> Self {
        Self(tokio::spawn(async move {
            lifetime.cancelled().await;
            if let Some(stream) = stream {
                stream.cancel();
            } else {
                if let Some(response) = response {
                    response.cancel();
                }
                if let Some(close) = close {
                    close.close();
                }
            }
        }))
    }
}

impl Drop for IdentityResponseGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl SharedConnectionHandler {
    pub(crate) fn new(
        http_bearer_admission: Arc<dyn HttpIdentityAdmission>,
        factory: Arc<dyn StandaloneRequestFactory>,
        upgrade_runtime: Arc<UpgradeRuntime>,
        static_tls: Option<Arc<StaticTlsAcceptor>>,
        connect_mitm_over_http: Option<Arc<MitmTlsAcceptor>>,
        connect_mitm_over_https: Option<Arc<MitmTlsAcceptor>>,
        transparent_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    ) -> Self {
        Self {
            http_bearer_admission,
            factory,
            upgrade_runtime,
            static_tls,
            explicit_http_mitm_tls: connect_mitm_over_http,
            explicit_https_mitm_tls: connect_mitm_over_https,
            transparent_https_mitm_tls,
        }
    }

    async fn activate(
        &self,
        config: &ListenerConfig,
        socket: AcceptedSocket,
        shutdown: &mut ConnectionShutdown,
    ) -> Result<
        (
            SelectedConnection,
            StandaloneIngressProjection,
            BoundIdentity,
            Option<ExecutionContext>,
        ),
        ConnectionActivationError,
    > {
        let AcceptedSocket {
            stream,
            facts:
                ConnectionFacts {
                    projection,
                    original_destination,
                    identity,
                    execution_context: admitted_execution_context,
                },
        } = socket;
        let (identity, execution_context) = resolve_direct_ingress_evidence(
            config,
            &projection,
            identity,
            admitted_execution_context,
        )?;
        let protocol_deadline = Instant::now() + config.limits().request_header_timeout();
        let selected = match config.mode() {
            ListenerMode::ExplicitHttp => {
                activate_explicit_plaintext(stream, config.protocols(), protocol_deadline, shutdown)
                    .await
            }
            ListenerMode::TransparentHttp => {
                activate_transparent_plaintext(
                    stream,
                    config.protocols(),
                    original_destination.ok_or(ConnectionActivationError::Invariant)?,
                    protocol_deadline,
                    shutdown,
                )
                .await
            }
            ListenerMode::ExplicitHttps => {
                Box::pin(activate_explicit_tls(
                    stream,
                    self.static_tls
                        .as_deref()
                        .ok_or(ConnectionActivationError::Invariant)?,
                    Instant::now()
                        + config
                            .handshake_timeout()
                            .ok_or(ConnectionActivationError::Invariant)?,
                    shutdown,
                ))
                .await
            }
            ListenerMode::TransparentHttps => {
                Box::pin(activate_transparent_tls(
                    stream,
                    self.transparent_https_mitm_tls
                        .as_deref()
                        .ok_or(ConnectionActivationError::Invariant)?,
                    original_destination.ok_or(ConnectionActivationError::Invariant)?,
                    Instant::now()
                        + config
                            .handshake_timeout()
                            .ok_or(ConnectionActivationError::Invariant)?,
                    shutdown,
                ))
                .await
            }
            ListenerMode::OriginHttp => {
                activate_origin_plaintext(stream, config.protocols(), protocol_deadline, shutdown)
                    .await
            }
            ListenerMode::OriginHttps => {
                Box::pin(activate_origin_tls(
                    stream,
                    self.static_tls
                        .as_deref()
                        .ok_or(ConnectionActivationError::Invariant)?,
                    Instant::now()
                        + config
                            .handshake_timeout()
                            .ok_or(ConnectionActivationError::Invariant)?,
                    shutdown,
                ))
                .await
            }
        };
        selected.map(|selected| (selected, projection, identity, execution_context))
    }
}

fn resolve_direct_ingress_evidence(
    config: &ListenerConfig,
    projection: &StandaloneIngressProjection,
    mut identity: BoundIdentity,
    admitted_execution_context: Option<ExecutionContext>,
) -> Result<(BoundIdentity, Option<ExecutionContext>), ConnectionActivationError> {
    let peer_binding = if config.transport() == ListenerTransport::Tcp {
        config.ingress_binding(
            projection
                .policy_peer_ip()
                .ok_or(ConnectionActivationError::Invariant)?,
        )
    } else {
        None
    };
    let binding_context = peer_binding
        .as_ref()
        .and_then(crate::HttpIngressBinding::execution_context)
        .cloned();
    if config.transport() == ListenerTransport::Tcp {
        identity.direct_evidence = Some(DirectHttpEvidence {
            peer_principal: peer_binding
                .as_ref()
                .and_then(crate::HttpIngressBinding::principal)
                .cloned(),
        });
    }
    let execution_context = match config.transport() {
        ListenerTransport::Tcp => binding_context
            .or(admitted_execution_context)
            .or_else(|| config.execution_context().cloned()),
        ListenerTransport::AccessFlow => {
            if config.execution_context().is_some() {
                return Err(ConnectionActivationError::Invariant);
            }
            admitted_execution_context
        }
    };
    Ok((identity, execution_context))
}

impl ListenerConnectionHandler for SharedConnectionHandler {
    fn serve(
        &self,
        config: ListenerConfig,
        socket: AcceptedSocket,
        mut shutdown: ConnectionShutdown,
    ) -> ConnectionFuture {
        let handler = Self {
            http_bearer_admission: Arc::clone(&self.http_bearer_admission),
            factory: Arc::clone(&self.factory),
            upgrade_runtime: Arc::clone(&self.upgrade_runtime),
            static_tls: self.static_tls.clone(),
            explicit_http_mitm_tls: self.explicit_http_mitm_tls.clone(),
            explicit_https_mitm_tls: self.explicit_https_mitm_tls.clone(),
            transparent_https_mitm_tls: self.transparent_https_mitm_tls.clone(),
        };
        Box::pin(async move {
            let (selected, projection, identity, execution_context) =
                match Box::pin(handler.activate(&config, socket, &mut shutdown)).await {
                    Ok(activated) => activated,
                    Err(ConnectionActivationError::Shutdown) => return Ok(()),
                    Err(ConnectionActivationError::Invariant) => {
                        return Err(ConnectionHandlerError::Internal(
                            RuntimeError::ServiceFailure,
                        ));
                    }
                    Err(
                        error @ ConnectionActivationError::Tls(MitmTlsError::CapacityExceeded(
                            denial,
                        )),
                    ) => {
                        handler.factory.resource_admission_denied(
                            SharedResourceAdmissionContext::new(config.mode(), config.transport()),
                            SharedResourceAdmissionDenial::Mitm(denial),
                        );
                        return Err(connection_activation_rejection(config.transport(), error));
                    }
                    Err(ConnectionActivationError::TlsSni {
                        phase,
                        error,
                        server_name,
                    }) => {
                        if let MitmTlsError::CapacityExceeded(denial) = error {
                            handler.factory.resource_admission_denied(
                                SharedResourceAdmissionContext::new(
                                    config.mode(),
                                    config.transport(),
                                ),
                                SharedResourceAdmissionDenial::Mitm(denial),
                            );
                        }
                        return Err(connection_activation_rejection(
                            config.transport(),
                            ConnectionActivationError::TlsSni {
                                phase,
                                error,
                                server_name,
                            },
                        ));
                    }
                    Err(error) => {
                        return Err(connection_activation_rejection(config.transport(), error));
                    }
                };
            let connect_mitm_tls = match config.mode() {
                ListenerMode::ExplicitHttp => handler.explicit_http_mitm_tls.clone(),
                ListenerMode::ExplicitHttps => handler.explicit_https_mitm_tls.clone(),
                ListenerMode::TransparentHttp
                | ListenerMode::TransparentHttps
                | ListenerMode::OriginHttp
                | ListenerMode::OriginHttps => None,
            };
            let identity_lifetime = identity.lifetime();
            let end = serve_selected_connection(
                selected,
                config,
                SharedHttpServices {
                    http_bearer_admission: Arc::clone(&handler.http_bearer_admission),
                    factory: Arc::clone(&handler.factory),
                    upgrade_runtime: Arc::clone(&handler.upgrade_runtime),
                    connect_mitm_tls,
                },
                ConnectionClientFacts {
                    projection,
                    identity,
                    execution_context,
                },
                shutdown,
                Some(identity_lifetime),
            )
            .await;
            match end {
                ConnectionEnd::InternalFailure => Err(ConnectionHandlerError::Internal(
                    RuntimeError::ServiceFailure,
                )),
                ConnectionEnd::Complete | ConnectionEnd::Shutdown | ConnectionEnd::Cancelled => {
                    Ok(())
                }
            }
        })
    }
}

#[allow(clippy::match_same_arms)]
fn connection_activation_rejection(
    transport: ListenerTransport,
    error: ConnectionActivationError,
) -> ConnectionHandlerError {
    let runtime = match &error {
        ConnectionActivationError::DeadlineExceeded => RuntimeError::DeadlineExceeded,
        ConnectionActivationError::Transport => RuntimeError::ServiceFailure,
        ConnectionActivationError::Tls(error) => tls_rejection_runtime(*error),
        ConnectionActivationError::TlsSni { error, .. } => tls_rejection_runtime(*error),
        ConnectionActivationError::Shutdown | ConnectionActivationError::Invariant => {
            RuntimeError::ServiceFailure
        }
    };
    if transport != ListenerTransport::AccessFlow {
        return ConnectionHandlerError::Rejected(ConnectionRejection::runtime(runtime));
    }
    let (phase, reason, server_name) = match error {
        ConnectionActivationError::DeadlineExceeded => (
            HttpAccessConnectionRejectionPhase::ProtocolSelection,
            HttpAccessConnectionRejectionReason::DeadlineExceeded,
            None,
        ),
        ConnectionActivationError::Transport => (
            HttpAccessConnectionRejectionPhase::ProtocolSelection,
            HttpAccessConnectionRejectionReason::Transport,
            None,
        ),
        ConnectionActivationError::Tls(error) => {
            let (phase, reason) = tls_rejection(error);
            (phase, reason, None)
        }
        ConnectionActivationError::TlsSni {
            phase,
            error,
            server_name,
        } => tls_sni_rejection(phase, error, server_name),
        ConnectionActivationError::Shutdown | ConnectionActivationError::Invariant => {
            unreachable!("shutdown and invariant activation failures are handled separately")
        }
    };
    ConnectionHandlerError::Rejected(ConnectionRejection::access_flow(
        runtime,
        phase,
        reason,
        server_name,
    ))
}

#[allow(clippy::match_same_arms)]
fn tls_sni_rejection(
    phase: MitmTlsSniFailurePhase,
    error: MitmTlsError,
    server_name: Option<CanonicalHost>,
) -> (
    HttpAccessConnectionRejectionPhase,
    HttpAccessConnectionRejectionReason,
    Option<CanonicalHost>,
) {
    let phase = match phase {
        MitmTlsSniFailurePhase::ClientHello => HttpAccessConnectionRejectionPhase::TlsClientHello,
        MitmTlsSniFailurePhase::Identity => HttpAccessConnectionRejectionPhase::TlsIdentity,
        MitmTlsSniFailurePhase::Handshake => HttpAccessConnectionRejectionPhase::TlsHandshake,
        _ => HttpAccessConnectionRejectionPhase::TlsIdentity,
    };
    (phase, tls_rejection_reason(error), server_name)
}

fn tls_rejection_runtime(error: MitmTlsError) -> RuntimeError {
    if error == MitmTlsError::DeadlineExceeded {
        RuntimeError::DeadlineExceeded
    } else {
        RuntimeError::RequestRejected
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TlsRejectionKind {
    InvalidIdentity,
    InvalidServerName,
    MissingServerName,
    ServerNameMismatch,
    ApplicationProtocol,
    DeadlineExceeded,
    ShuttingDown,
    CapacityExceeded,
    Transport,
    Handshake,
    Unknown,
}

fn tls_rejection_kind(error: MitmTlsError) -> TlsRejectionKind {
    match error {
        MitmTlsError::InvalidIdentity => TlsRejectionKind::InvalidIdentity,
        MitmTlsError::InvalidServerName => TlsRejectionKind::InvalidServerName,
        MitmTlsError::MissingServerName => TlsRejectionKind::MissingServerName,
        MitmTlsError::ServerNameMismatch => TlsRejectionKind::ServerNameMismatch,
        MitmTlsError::ApplicationProtocol => TlsRejectionKind::ApplicationProtocol,
        MitmTlsError::DeadlineExceeded => TlsRejectionKind::DeadlineExceeded,
        MitmTlsError::ShuttingDown => TlsRejectionKind::ShuttingDown,
        MitmTlsError::CapacityExceeded(_) => TlsRejectionKind::CapacityExceeded,
        MitmTlsError::Transport => TlsRejectionKind::Transport,
        MitmTlsError::Handshake => TlsRejectionKind::Handshake,
        _ => TlsRejectionKind::Unknown,
    }
}

#[allow(clippy::match_same_arms)]
fn tls_rejection(
    error: MitmTlsError,
) -> (
    HttpAccessConnectionRejectionPhase,
    HttpAccessConnectionRejectionReason,
) {
    let kind = tls_rejection_kind(error);
    (
        tls_rejection_phase_kind(kind),
        tls_rejection_reason_kind(kind),
    )
}

fn tls_rejection_phase_kind(kind: TlsRejectionKind) -> HttpAccessConnectionRejectionPhase {
    match kind {
        TlsRejectionKind::InvalidServerName
        | TlsRejectionKind::MissingServerName
        | TlsRejectionKind::ServerNameMismatch
        | TlsRejectionKind::ApplicationProtocol => {
            HttpAccessConnectionRejectionPhase::TlsClientHello
        }
        TlsRejectionKind::InvalidIdentity
        | TlsRejectionKind::ShuttingDown
        | TlsRejectionKind::CapacityExceeded
        | TlsRejectionKind::Unknown => HttpAccessConnectionRejectionPhase::TlsIdentity,
        TlsRejectionKind::DeadlineExceeded
        | TlsRejectionKind::Transport
        | TlsRejectionKind::Handshake => HttpAccessConnectionRejectionPhase::TlsHandshake,
    }
}

fn tls_rejection_reason(error: MitmTlsError) -> HttpAccessConnectionRejectionReason {
    tls_rejection_reason_kind(tls_rejection_kind(error))
}

fn tls_rejection_reason_kind(kind: TlsRejectionKind) -> HttpAccessConnectionRejectionReason {
    match kind {
        TlsRejectionKind::InvalidIdentity
        | TlsRejectionKind::ShuttingDown
        | TlsRejectionKind::Unknown => HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
        TlsRejectionKind::InvalidServerName | TlsRejectionKind::ServerNameMismatch => {
            HttpAccessConnectionRejectionReason::InvalidServerName
        }
        TlsRejectionKind::MissingServerName => {
            HttpAccessConnectionRejectionReason::MissingServerName
        }
        TlsRejectionKind::ApplicationProtocol => {
            HttpAccessConnectionRejectionReason::ApplicationProtocol
        }
        TlsRejectionKind::DeadlineExceeded => HttpAccessConnectionRejectionReason::DeadlineExceeded,
        TlsRejectionKind::CapacityExceeded => HttpAccessConnectionRejectionReason::CapacityExceeded,
        TlsRejectionKind::Transport => HttpAccessConnectionRejectionReason::Transport,
        TlsRejectionKind::Handshake => HttpAccessConnectionRejectionReason::Handshake,
    }
}

#[derive(Clone)]
struct SharedHttpServices {
    http_bearer_admission: Arc<dyn HttpIdentityAdmission>,
    factory: Arc<dyn StandaloneRequestFactory>,
    upgrade_runtime: Arc<UpgradeRuntime>,
    connect_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
}

#[derive(Default)]
struct ConnectionClose {
    closed: AtomicBool,
    internal_failure: AtomicBool,
    changed: Notify,
}

impl ConnectionClose {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.changed.notify_one();
        }
    }

    fn fail(&self) {
        self.internal_failure.store(true, Ordering::Release);
        self.close();
    }

    fn is_internal_failure(&self) -> bool {
        self.internal_failure.load(Ordering::Acquire)
    }

    async fn notified(&self) {
        while !self.closed.load(Ordering::Acquire) {
            self.changed.notified().await;
        }
    }
}

fn serve_selected_connection(
    selected: SelectedConnection,
    config: ListenerConfig,
    services: SharedHttpServices,
    client: ConnectionClientFacts,
    shutdown: ConnectionShutdown,
    session_cancellation: Option<HttpIdentityLifetime>,
) -> Pin<Box<dyn std::future::Future<Output = ConnectionEnd> + Send + 'static>> {
    Box::pin(async move {
        let ConnectionClientFacts {
            projection,
            identity,
            execution_context,
        } = client;
        let (io, protocol, authority) = selected.into_parts();
        let listener_transport = config.transport();
        serve_http_io(HttpConnectionInput {
            io,
            protocol,
            authority: Arc::new(authority),
            config,
            services,
            projection,
            identity,
            execution_context,
            listener_transport,
            shutdown,
            session_cancellation,
        })
        .await
    })
}

struct ConnectionClientFacts {
    projection: StandaloneIngressProjection,
    identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectionEnd {
    Complete,
    Shutdown,
    Cancelled,
    InternalFailure,
}

struct HttpConnectionInput {
    io: BoxedConnectionIo,
    protocol: HttpProtocol,
    authority: Arc<ConnectionAuthority>,
    config: ListenerConfig,
    services: SharedHttpServices,
    projection: StandaloneIngressProjection,
    identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
    listener_transport: ListenerTransport,
    shutdown: ConnectionShutdown,
    session_cancellation: Option<HttpIdentityLifetime>,
}

struct ConnectionAuthenticationAdmission {
    permits: Arc<tokio::sync::Semaphore>,
    limit: usize,
}

impl ConnectionAuthenticationAdmission {
    fn new(limit: usize) -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(limit)),
            limit,
        }
    }
}

fn connection_authentication_permits(
    config: &ListenerConfig,
    listener_transport: ListenerTransport,
    identity: &BoundIdentity,
    admission: &dyn HttpIdentityAdmission,
) -> Option<Arc<ConnectionAuthenticationAdmission>> {
    (listener_transport == ListenerTransport::Tcp
        && matches!(
            config.mode(),
            ListenerMode::ExplicitHttp | ListenerMode::ExplicitHttps | ListenerMode::OriginHttps
        )
        && matches!(identity.context.as_ref(), IdentityContext::Disabled)
        && config.identity().carrier().is_some())
    .then(|| {
        let limit = admission.connection_authentication_capacity().get();
        Arc::new(ConnectionAuthenticationAdmission::new(limit))
    })
}

async fn serve_http_io(input: HttpConnectionInput) -> ConnectionEnd {
    let HttpConnectionInput {
        mut io,
        protocol,
        authority,
        config,
        services,
        projection,
        identity,
        execution_context,
        listener_transport,
        shutdown,
        session_cancellation,
    } = input;
    let validation = if protocol == HttpProtocol::Http1 {
        let Ok((validated, control)) = ValidatedIngressIo::try_new(io, false) else {
            return ConnectionEnd::Complete;
        };
        io = Box::new(validated);
        Some(control)
    } else {
        None
    };
    let close = Arc::new(ConnectionClose::default());
    let authentication_permits = connection_authentication_permits(
        &config,
        listener_transport,
        &identity,
        services.http_bearer_admission.as_ref(),
    );
    let (handoff_tx, handoff_rx) = mpsc::channel(1);
    let local_service = matches!(
        authority.request_evidence().ingress_mode,
        http_access_types::IngressMode::OriginHttp | http_access_types::IngressMode::OriginHttps
    ) && services.factory.origin_service().is_some();
    let service = RequestService {
        services,
        authority,
        projection,
        identity,
        execution_context,
        listener_transport,
        config: config.clone(),
        connect_policy: config.http1_connect_policy(),
        protocol,
        validation,
        close: Arc::clone(&close),
        shutdown: shutdown.clone(),
        handoff_tx,
        authentication_permits,
    };
    if protocol == HttpProtocol::Http2 {
        let (executor, task_set) = H2StreamExecutor::for_listener(local_service);
        let mut http = hyper::server::conn::http2::Builder::new(executor);
        http.max_header_list_size(
            u32::try_from(PARSER_STORE_BYTES).expect("the parser store fits the H2 settings field"),
        );
        http.max_concurrent_streams(config.limits().max_concurrent_streams());
        http.keep_alive_interval(config.limits().request_header_timeout());
        http.keep_alive_timeout(config.limits().request_header_timeout());
        http.timer(TokioTimer::new());
        let connection = Box::pin(http.serve_connection(TokioIo::new(io), service));
        HttpConnectionDriver::new(connection, handoff_rx, |mut connection| {
            connection.as_mut().graceful_shutdown();
        })
        .run(shutdown, session_cancellation, close, task_set)
        .await
    } else {
        let (_executor, task_set) = H2StreamExecutor::new();
        let http = http1_server_builder(config.limits().request_header_timeout());
        let connection = Box::pin(
            http.serve_connection(TokioIo::new(io), service)
                .with_upgrades(),
        );
        let drive = HttpConnectionDriver::new(connection, handoff_rx, |mut connection| {
            connection.as_mut().graceful_shutdown();
        })
        .run(shutdown, session_cancellation, close, task_set);
        if local_service {
            crate::origin_service::with_write_timeout(drive)
                .await
                .unwrap_or(ConnectionEnd::Cancelled)
        } else {
            drive.await
        }
    }
}

pub(crate) fn http1_server_builder(
    request_header_timeout: std::time::Duration,
) -> hyper::server::conn::http1::Builder {
    let mut http = hyper::server::conn::http1::Builder::new();
    http.max_headers(MAX_HEADER_FIELDS);
    http.keep_alive(true);
    http.half_close(true);
    http.header_read_timeout(request_header_timeout);
    http.timer(TokioTimer::new());
    http
}

struct HttpConnectionDriver<Connection, Shutdown> {
    connection: Pin<Box<Connection>>,
    graceful_shutdown: Shutdown,
    handoff_rx: mpsc::Receiver<ConnectionHandoff>,
    owned_tasks: JoinSet<Result<(), RuntimeError>>,
    committed_upgrades: Vec<CommittedUpgrade>,
    terminal_cause: Option<UpgradeTerminalCause>,
    state: BTreeSet<ConnectionDriverState>,
    end: ConnectionEnd,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ConnectionDriverState {
    ConnectionDone,
    ReceiverClosed,
    CloseSeen,
    StopSeen,
}

impl<Connection, Shutdown> HttpConnectionDriver<Connection, Shutdown>
where
    Connection: Future<Output = Result<(), hyper::Error>>,
    Shutdown: FnMut(Pin<&mut Connection>),
{
    fn new(
        connection: Pin<Box<Connection>>,
        handoff_rx: mpsc::Receiver<ConnectionHandoff>,
        graceful_shutdown: Shutdown,
    ) -> Self {
        Self {
            connection,
            graceful_shutdown,
            handoff_rx,
            owned_tasks: JoinSet::new(),
            committed_upgrades: Vec::new(),
            terminal_cause: None,
            state: BTreeSet::new(),
            end: ConnectionEnd::Complete,
        }
    }

    fn stop(&mut self, end: ConnectionEnd, cause: UpgradeTerminalCause, abort_tasks: bool) {
        self.state.insert(ConnectionDriverState::StopSeen);
        self.end = end;
        self.handoff_rx.close();
        let cause = *self.terminal_cause.get_or_insert(cause);
        submit_upgrade_terminal(&self.committed_upgrades, cause);
        if !self.state.contains(&ConnectionDriverState::ConnectionDone) {
            (self.graceful_shutdown)(self.connection.as_mut());
        }
        if abort_tasks {
            self.owned_tasks.abort_all();
        }
    }

    async fn run(
        mut self,
        mut shutdown: ConnectionShutdown,
        session_cancellation: Option<HttpIdentityLifetime>,
        close: Arc<ConnectionClose>,
        mut task_set: H2StreamTaskSet,
    ) -> ConnectionEnd {
        let mut h2_done = false;
        while !self.state.contains(&ConnectionDriverState::ConnectionDone)
            || !self.state.contains(&ConnectionDriverState::ReceiverClosed)
            || !self.owned_tasks.is_empty()
        {
            tokio::select! {
                biased;
                () = shutdown.requested(), if !self.state.contains(&ConnectionDriverState::StopSeen) => {
                    self.stop(ConnectionEnd::Shutdown, UpgradeTerminalCause::Shutdown, false);
                }
                () = session_cancelled(session_cancellation.as_ref()), if !self.state.contains(&ConnectionDriverState::StopSeen) => {
                    self.handoff_rx.close();
                    submit_upgrade_terminal(
                        &self.committed_upgrades,
                        UpgradeTerminalCause::Cancelled,
                    );
                    self.owned_tasks.abort_all();
                    return ConnectionEnd::Cancelled;
                }
                () = close.notified(), if !self.state.contains(&ConnectionDriverState::CloseSeen)
                    && !self.state.contains(&ConnectionDriverState::ConnectionDone) => {
                    self.state.insert(ConnectionDriverState::CloseSeen);
                    if close.is_internal_failure() {
                        self.stop(ConnectionEnd::InternalFailure, UpgradeTerminalCause::RelayError, true);
                    } else {
                        self.handoff_rx.close();
                        (self.graceful_shutdown)(self.connection.as_mut());
                    }
                }
                result = &mut self.connection, if !self.state.contains(&ConnectionDriverState::ConnectionDone) => {
                    self.state.insert(ConnectionDriverState::ConnectionDone);
                    self.handoff_rx.close();
                    if close.is_internal_failure() {
                        self.stop(ConnectionEnd::InternalFailure, UpgradeTerminalCause::RelayError, true);
                    } else if result.is_err() {
                        let cause = *self
                            .terminal_cause
                            .get_or_insert(UpgradeTerminalCause::RelayError);
                        submit_upgrade_terminal(&self.committed_upgrades, cause);
                    }
                }
                handoff = self.handoff_rx.recv(), if !self.state.contains(&ConnectionDriverState::ReceiverClosed) => match handoff {
                    Some(ConnectionHandoff::Connect(plan)) => {
                        self.owned_tasks.spawn(plan.run());
                    }
                    Some(ConnectionHandoff::Upgrade(committed)) => {
                        if let Some(cause) = self.terminal_cause {
                            committed.submit_terminal(cause);
                        }
                        self.committed_upgrades.push(committed.clone());
                        self.owned_tasks.spawn(async move { committed.wait_closed().await });
                    }
                    None => {
                        self.state.insert(ConnectionDriverState::ReceiverClosed);
                    }
                },
                joined = self.owned_tasks.join_next(), if !self.owned_tasks.is_empty() => {
                    let internal_failure = match joined {
                        Some(Ok(Err(_))) => true,
                        Some(Err(error)) => error.is_panic(),
                        Some(Ok(Ok(()))) | None => false,
                    };
                    if internal_failure {
                        self.stop(ConnectionEnd::InternalFailure, UpgradeTerminalCause::RelayError, true);
                    }
                }
                result = task_set.joined(), if !h2_done => {
                    h2_done = true;
                    if result.is_err() {
                        self.stop(ConnectionEnd::InternalFailure, UpgradeTerminalCause::RelayError, true);
                    }
                }
            }
        }
        if !h2_done && join_h2_tasks(task_set).await.is_err() {
            self.end = ConnectionEnd::InternalFailure;
        }
        self.end
    }
}

fn submit_upgrade_terminal(upgrades: &[CommittedUpgrade], cause: UpgradeTerminalCause) {
    for upgrade in upgrades {
        upgrade.submit_terminal(cause);
    }
}

async fn session_cancelled(cancellation: Option<&HttpIdentityLifetime>) {
    match cancellation {
        Some(cancellation) => cancellation.cancelled().await,
        None => std::future::pending().await,
    }
}

#[derive(Clone)]
struct RequestService {
    services: SharedHttpServices,
    authority: Arc<ConnectionAuthority>,
    projection: StandaloneIngressProjection,
    identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
    listener_transport: ListenerTransport,
    config: ListenerConfig,
    connect_policy: Http1ConnectPolicy,
    protocol: HttpProtocol,
    validation: Option<IngressValidationControl>,
    close: Arc<ConnectionClose>,
    shutdown: ConnectionShutdown,
    handoff_tx: mpsc::Sender<ConnectionHandoff>,
    authentication_permits: Option<Arc<ConnectionAuthenticationAdmission>>,
}

impl Service<Request<Incoming>> for RequestService {
    type Response = Response<DownstreamResponseBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>,
    >;

    #[allow(clippy::too_many_lines)]
    fn call(&self, mut request: Request<Incoming>) -> Self::Future {
        let identity_deadline =
            Instant::now().checked_add(self.config.limits().request_header_timeout());
        let services = self.services.clone();
        let authority = Arc::clone(&self.authority);
        let close = Arc::clone(&self.close);
        let projection = self.projection.clone();
        let identity = self.identity.clone();
        let execution_context = self.execution_context.clone();
        let listener_transport = self.listener_transport;
        let connect_policy = self.connect_policy;
        let protocol = self.protocol;
        let config = self.config.clone();
        let shutdown = self.shutdown.clone();
        let handoff_tx = self.handoff_tx.clone();
        let authentication_permits = self.authentication_permits.clone();
        let ticket = claim_ingress_validation(&mut request, self.validation.as_ref());
        Box::pin(async move {
            let version = neutral_version(request.version()).unwrap_or(match protocol {
                HttpProtocol::Http1 => HttpVersion::Http11,
                HttpProtocol::Http2 => HttpVersion::Http2,
            });
            let mut ticket = match ticket {
                Ok(ticket) => ticket,
                Err(owner) => {
                    let mut handled =
                        failure_with_body_owner(StatusCode::BAD_REQUEST, version, owner);
                    handled.apply_connection_close();
                    close.close();
                    return Ok(handled.response);
                }
            };
            let listener_connect_denied =
                listener_connect_denied(request.method(), protocol, connect_policy);
            let response_header_policy = services
                .http_bearer_admission
                .ingress_header_policy()
                .for_identity(config.identity());
            let mut handled = if request.method() == http::Method::CONNECT {
                dispatch_connect_request(
                    ConnectDispatch {
                        services,
                        authority,
                        projection,
                        identity,
                        execution_context,
                        listener_connect_denied,
                        config,
                        shutdown,
                        handoff_tx,
                        identity_deadline,
                        authentication_permits,
                        #[cfg(test)]
                        connect_tls_preparation_gate: None,
                    },
                    request,
                    &mut ticket,
                )
                .await
            } else {
                let evidence = authority.request_evidence();
                Box::pin(dispatch_request(
                    RequestDispatch {
                        factory: services.factory.as_ref(),
                        authority: evidence,
                        projection,
                        connection_identity: identity,
                        execution_context,
                        listener_transport,
                        listener_connect_denied,
                        identity: config.identity(),
                        identity_deadline,
                        cancellation: HttpRequestCancellation::new(shutdown),
                        http_bearer_admission: services.http_bearer_admission.as_ref(),
                        authentication_permits,
                        upgrade_context: Some(UpgradeDispatchContext {
                            runtime: Arc::clone(&services.upgrade_runtime),
                            handoff_tx,
                            connection_close: Arc::clone(&close),
                        }),
                    },
                    request,
                    &mut ticket,
                ))
                .await
            };
            apply_response_header_policy(&mut handled.response, &response_header_policy);
            handled
                .response
                .body_mut()
                .set_header_policy(response_header_policy);
            if protocol == HttpProtocol::Http1 {
                if let Some(ticket) = ticket.take() {
                    if handled.close_connection {
                        handled
                            .response
                            .body_mut()
                            .retain_owner(Box::new(ticket.defer_close()));
                    } else if ticket.resolve(handled.disposition).is_err() {
                        handled = replace_with_failure_retaining_body(
                            handled,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            version,
                        );
                    }
                }
                if handled.close_connection {
                    handled.apply_connection_close();
                }
            } else if handled.close_connection {
                if let Some(cancellation) = H2StreamCancellation::current() {
                    cancellation.cancel();
                    // Return control to the stream-owner select before this
                    // ready response can be encoded to completion in the same
                    // poll that requested the reset.
                    tokio::task::yield_now().await;
                } else {
                    handled = replace_with_failure_retaining_body(
                        handled,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        HttpVersion::Http2,
                    );
                    close.fail();
                }
            }
            if let Some(selection) = handled.forwarding.take() {
                selection.observation.publish_listener_response();
            }
            Ok(handled.response)
        })
    }
}

#[derive(Clone)]
struct HttpRequestCancellation {
    connection: ConnectionShutdown,
    stream: Option<H2StreamCancellation>,
}

impl HttpRequestCancellation {
    fn new(connection: ConnectionShutdown) -> Self {
        Self {
            connection,
            stream: H2StreamCancellation::current(),
        }
    }
}

impl AccessCancellation for HttpRequestCancellation {
    fn is_cancelled(&self) -> bool {
        self.connection.is_cancelled()
            || self
                .stream
                .as_ref()
                .is_some_and(H2StreamCancellation::is_cancelled)
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            match &self.stream {
                Some(stream) => {
                    tokio::select! {
                        biased;
                        () = self.connection.cancelled() => {}
                        () = stream.cancelled() => {}
                    }
                }
                None => self.connection.cancelled().await,
            }
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HttpIdentityFailure {
    Forbidden,
    Required(ListenerIdentityCarrier),
    Invalid(ListenerIdentityCarrier),
    AmbiguousAuthorization,
    InvalidSubject,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthorizationBearerError {
    Invalid,
    Ambiguous,
}

fn authorization_bearer(value: &HeaderValue) -> Result<SensitiveBearer, AuthorizationBearerError> {
    let bytes = value.as_bytes();
    if bytes.contains(&b',') {
        return Err(AuthorizationBearerError::Ambiguous);
    }
    if bytes.len() < 7 {
        return Err(AuthorizationBearerError::Invalid);
    }
    let (scheme, presentation) = bytes.split_at(6);
    if !scheme.eq_ignore_ascii_case(b"bearer") || presentation.first() != Some(&b' ') {
        return Err(AuthorizationBearerError::Invalid);
    }
    SensitiveBearer::new(&presentation[1..]).map_err(|_| AuthorizationBearerError::Invalid)
}

// Bound the encoded field before allocating decoding storage. PrincipalId owns
// the exact username grammar; SensitiveBearer owns the exact token grammar.
const MAX_PROXY_BASIC_DECODED: usize = 256 + 1 + access_identity::MAX_BEARER_LEN;
const MAX_PROXY_BASIC_ENCODED: usize = MAX_PROXY_BASIC_DECODED.div_ceil(3) * 4;

fn proxy_authorization_basic(value: &HeaderValue) -> Option<(PrincipalId, SensitiveBearer)> {
    let bytes = value.as_bytes();
    if bytes.len() < 7 || bytes.len() > 6 + MAX_PROXY_BASIC_ENCODED {
        return None;
    }
    if !bytes[..6].eq_ignore_ascii_case(b"Basic ") {
        return None;
    }
    // Decode directly into clearing storage, including partially decoded errors.
    let mut decoded = Zeroizing::new(vec![0; MAX_PROXY_BASIC_DECODED + 2]);
    let length = base64::engine::general_purpose::STANDARD
        .decode_slice(&bytes[6..], decoded.as_mut_slice())
        .ok()?;
    if length > MAX_PROXY_BASIC_DECODED {
        return None;
    }
    let decoded = &decoded[..length];
    let separator = decoded.iter().position(|byte| *byte == b':')?;
    let principal = PrincipalId::new(std::str::from_utf8(&decoded[..separator]).ok()?).ok()?;
    let bearer = SensitiveBearer::new(&decoded[separator + 1..]).ok()?;
    Some((principal, bearer))
}

struct IdentityPresentations {
    x_aw_count: usize,
    x_aw_bearer: Option<SensitiveBearer>,
    authorization_bearer: Option<SensitiveBearer>,
    proxy_basic: Option<(PrincipalId, SensitiveBearer)>,
}

fn consume_identity_presentations<B>(
    request: &mut Request<B>,
    identity: ListenerIdentityContract,
) -> Result<IdentityPresentations, HttpIdentityFailure> {
    let x_aw_values = request.headers().get_all(HTTP_IDENTITY_TOKEN_HEADER);
    let x_aw_count = x_aw_values.iter().count();
    let x_aw_bearer = (x_aw_count == 1)
        .then(|| x_aw_values.iter().next())
        .flatten()
        .and_then(|value| SensitiveBearer::new(value.as_bytes()).ok());
    request.headers_mut().remove(HTTP_IDENTITY_TOKEN_HEADER);

    let proxy_count = request
        .headers()
        .get_all(PROXY_AUTHORIZATION)
        .iter()
        .count();
    let proxy_basic =
        if identity.carrier() == Some(ListenerIdentityCarrier::ProxyAuthorizationBasic) {
            let parsed = (proxy_count == 1)
                .then(|| request.headers().get(PROXY_AUTHORIZATION))
                .flatten()
                .and_then(proxy_authorization_basic);
            request.headers_mut().remove(PROXY_AUTHORIZATION);
            if x_aw_count != 0 || proxy_count > 1 || (proxy_count == 1 && parsed.is_none()) {
                return Err(HttpIdentityFailure::Invalid(
                    ListenerIdentityCarrier::ProxyAuthorizationBasic,
                ));
            }
            parsed
        } else {
            // Reject competing proxy credentials on another active HTTP identity
            // contract; disabled listeners retain their existing stripping behavior.
            if proxy_count != 0 && identity.mode() != ListenerIdentityMode::Disabled {
                request.headers_mut().remove(PROXY_AUTHORIZATION);
                return Err(identity
                    .carrier()
                    .map_or(HttpIdentityFailure::Forbidden, HttpIdentityFailure::Invalid));
            }
            None
        };

    let authorization_count = request.headers().get_all(AUTHORIZATION).iter().count();
    let authorization_bearer =
        if identity.carrier() == Some(ListenerIdentityCarrier::AuthorizationBearer) {
            let bearer = (authorization_count == 1)
                .then(|| request.headers().get_all(AUTHORIZATION).iter().next())
                .flatten()
                .map(authorization_bearer);
            request.headers_mut().remove(AUTHORIZATION);
            bearer
        } else {
            None
        };

    if identity.carrier() == Some(ListenerIdentityCarrier::AuthorizationBearer) {
        if x_aw_count != 0 {
            return Err(HttpIdentityFailure::Invalid(
                ListenerIdentityCarrier::XAwIdentityToken,
            ));
        }
        if authorization_count > 1
            || matches!(
                authorization_bearer.as_ref(),
                Some(Err(AuthorizationBearerError::Ambiguous))
            )
        {
            return Err(HttpIdentityFailure::AmbiguousAuthorization);
        }
        if matches!(
            authorization_bearer.as_ref(),
            Some(Err(AuthorizationBearerError::Invalid))
        ) {
            return Err(HttpIdentityFailure::Invalid(
                ListenerIdentityCarrier::AuthorizationBearer,
            ));
        }
    } else if x_aw_count > 1 || (x_aw_count == 1 && x_aw_bearer.is_none()) {
        return Err(HttpIdentityFailure::Invalid(
            ListenerIdentityCarrier::XAwIdentityToken,
        ));
    }

    Ok(IdentityPresentations {
        x_aw_count,
        x_aw_bearer,
        authorization_bearer: authorization_bearer.and_then(Result::ok),
        proxy_basic,
    })
}

fn consume_subject<B>(
    request: &mut Request<B>,
    identity: ListenerIdentityContract,
) -> Result<Option<access_identity::AssertedSubjectName>, HttpIdentityFailure> {
    let Some(name) = identity.subject_header() else {
        return Ok(None);
    };
    let mut values = request.headers().get_all(name).iter();
    let value = values.next().ok_or(HttpIdentityFailure::InvalidSubject)?;
    if values.next().is_some() {
        return Err(HttpIdentityFailure::InvalidSubject);
    }
    let value = value
        .to_str()
        .map_err(|_| HttpIdentityFailure::InvalidSubject)?;
    let subject = access_identity::AssertedSubjectName::new(value)
        .map_err(|_| HttpIdentityFailure::InvalidSubject)?;
    request.headers_mut().remove(name);
    Ok(Some(subject))
}

fn check_ingress_header_policy<B>(
    request: &mut Request<B>,
    identity: ListenerIdentityContract,
    policy: &crate::HttpIngressHeaderPolicy,
) -> Result<(), HttpIdentityFailure> {
    let protected = |name: &str| {
        policy.protects(name)
            || name == HTTP_IDENTITY_TOKEN_HEADER
            || identity.subject_header() == Some(name)
            || matches!(name, "authorization" | "proxy-authorization")
    };
    for name in request.headers().keys() {
        let name = name.as_str();
        if (identity.subject_header().is_some()
            && (name == HTTP_IDENTITY_TOKEN_HEADER || matches!(name, "proxy-authorization")))
            || (policy.rejects(name) && identity.subject_header() != Some(name))
            || (identity.subject_header().is_some()
                && policy.strips(name)
                && identity.subject_header() != Some(name))
        {
            return Err(HttpIdentityFailure::InvalidSubject);
        }
    }
    for field in ["connection", "trailer"] {
        for value in request.headers().get_all(field) {
            let value = value
                .to_str()
                .map_err(|_| HttpIdentityFailure::InvalidSubject)?;
            if value
                .split(',')
                .any(|name| protected(&name.trim().to_ascii_lowercase()))
            {
                return Err(HttpIdentityFailure::InvalidSubject);
            }
        }
    }
    let remove: Vec<_> = request
        .headers()
        .keys()
        .filter(|name| {
            policy.strips(name.as_str()) && identity.subject_header() != Some(name.as_str())
        })
        .cloned()
        .collect();
    for name in remove {
        request.headers_mut().remove(name);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn admit_http_identity(
    identity_contract: ListenerIdentityContract,
    bearer: Option<SensitiveBearer>,
    peer_principal: Option<crate::HttpIngressPrincipal>,
    subject: Option<access_identity::AssertedSubjectName>,
    listener_mode: ListenerMode,
    transport: ListenerTransport,
    admission: &dyn HttpIdentityAdmission,
    authentication_permits: Option<&Arc<ConnectionAuthenticationAdmission>>,
    deadline: Option<Instant>,
    cancellation: &dyn AccessCancellation,
    carrier: Option<ListenerIdentityCarrier>,
) -> Result<BoundIdentity, HttpIdentityFailure> {
    let Some(deadline) = deadline else {
        return Err(HttpIdentityFailure::Unavailable);
    };
    if cancellation.is_cancelled() || Instant::now() >= deadline {
        return Err(HttpIdentityFailure::Unavailable);
    }
    let _connection_permit = if bearer.is_some() {
        let Some(authentication_permits) = authentication_permits else {
            return Err(HttpIdentityFailure::Unavailable);
        };
        Some(
            match Arc::clone(&authentication_permits.permits).try_acquire_owned() {
                Ok(permit) => permit,
                Err(tokio::sync::TryAcquireError::NoPermits) => {
                    admission.authentication_admission_denied(
                        HttpAuthenticationAdmissionContext::new(listener_mode, transport),
                        HttpAuthenticationAdmissionDenial::connection(
                            authentication_permits.limit,
                            authentication_permits.limit,
                        ),
                    );
                    return Err(HttpIdentityFailure::Unavailable);
                }
                Err(tokio::sync::TryAcquireError::Closed) => {
                    return Err(HttpIdentityFailure::Unavailable);
                }
            },
        )
    } else {
        None
    };
    let credential_present = bearer.is_some();
    let anonymous_allowed = identity_contract.mode() == ListenerIdentityMode::Optional
        && bearer.is_none()
        && (identity_contract.source() == Some(crate::ListenerIdentitySource::Token)
            || peer_principal.is_none());
    let evidence = match subject {
        Some(subject) => crate::HttpIdentityEvidence::AssertedSubject {
            bearer: bearer.ok_or(HttpIdentityFailure::Required(
                ListenerIdentityCarrier::AuthorizationBearer,
            ))?,
            subject,
        },
        None => crate::HttpIdentityEvidence::Ordinary {
            bearer,
            peer_principal,
        },
    };
    let input =
        HttpIdentityAdmissionInput::new(identity_contract, evidence, deadline, cancellation);
    let result = tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(HttpIdentityAdmissionError::Unavailable),
        () = tokio::time::sleep_until(deadline.into()) => {
            Err(HttpIdentityAdmissionError::Unavailable)
        }
        result = admission.admit(input) => result,
    };
    match result {
        Ok(admitted) => {
            if admitted.is_asserted() != identity_contract.subject_header().is_some() {
                return Err(HttpIdentityFailure::Unavailable);
            }
            if !(matches!(admitted.context(), IdentityContext::Authenticated(_))
                || anonymous_allowed && matches!(admitted.context(), IdentityContext::Anonymous))
            {
                return Err(HttpIdentityFailure::Unavailable);
            }
            let Some(identity) = BoundIdentity::from_http_admitted(admitted) else {
                return Err(HttpIdentityFailure::Unavailable);
            };
            if identity.lifetime.is_cancelled() {
                return Err(HttpIdentityFailure::Unavailable);
            }
            Ok(identity)
        }
        Err(HttpIdentityAdmissionError::Invalid) => {
            Err(carrier.map_or(HttpIdentityFailure::Forbidden, |carrier| {
                if credential_present {
                    HttpIdentityFailure::Invalid(carrier)
                } else {
                    HttpIdentityFailure::Required(carrier)
                }
            }))
        }
        Err(HttpIdentityAdmissionError::Forbidden) => Err(HttpIdentityFailure::Forbidden),
        Err(HttpIdentityAdmissionError::ResourceDenied(denial)) => {
            admission.authentication_admission_denied(
                HttpAuthenticationAdmissionContext::new(listener_mode, transport),
                denial,
            );
            Err(HttpIdentityFailure::Unavailable)
        }
        Err(HttpIdentityAdmissionError::Unavailable) => Err(HttpIdentityFailure::Unavailable),
    }
}

fn consume_http_identity_evidence<B>(
    request: &mut Request<B>,
    identity: ListenerIdentityContract,
    listener_mode: ListenerMode,
    transport: ListenerTransport,
    connection_identity: &BoundIdentity,
    admission: &dyn HttpIdentityAdmission,
) -> Result<
    (
        Option<access_identity::AssertedSubjectName>,
        IdentityPresentations,
    ),
    HttpIdentityFailure,
> {
    if identity.subject_header().is_some()
        && (listener_mode != ListenerMode::OriginHttps
            || transport != ListenerTransport::Tcp
            || connection_identity
                .direct_evidence
                .as_ref()
                .is_some_and(|evidence| evidence.peer_principal.is_some()))
    {
        return Err(HttpIdentityFailure::InvalidSubject);
    }
    let header_policy = admission.ingress_header_policy().for_identity(identity);
    check_ingress_header_policy(request, identity, &header_policy)?;
    let subject = consume_subject(request, identity)?;
    let presented = consume_identity_presentations(request, identity)?;

    Ok((subject, presented))
}

fn validate_inherited_identity_presentations(
    presented: &IdentityPresentations,
    identity: ListenerIdentityContract,
) -> Result<(), HttpIdentityFailure> {
    if presented.proxy_basic.is_some() {
        return Err(HttpIdentityFailure::Invalid(
            ListenerIdentityCarrier::ProxyAuthorizationBasic,
        ));
    }
    if presented.x_aw_bearer.is_some() {
        return Err(HttpIdentityFailure::Invalid(
            ListenerIdentityCarrier::XAwIdentityToken,
        ));
    }
    if identity.carrier() == Some(ListenerIdentityCarrier::AuthorizationBearer)
        && presented.authorization_bearer.is_some()
    {
        return Err(HttpIdentityFailure::Invalid(
            ListenerIdentityCarrier::AuthorizationBearer,
        ));
    }
    Ok(())
}

fn observe_identity_presentation_failure(
    admission: &dyn HttpIdentityAdmission,
    context: HttpAuthenticationAdmissionContext,
    failure: HttpIdentityFailure,
) {
    admission.identity_presentation_failed(
        context,
        if failure == HttpIdentityFailure::InvalidSubject {
            crate::HttpIdentityPresentationFailure::SubjectInvalid
        } else {
            crate::HttpIdentityPresentationFailure::CallerInvalid
        },
    );
}

#[allow(clippy::too_many_arguments)]
async fn authenticate_http_request<B>(
    request: &mut Request<B>,
    identity: ListenerIdentityContract,
    listener_mode: ListenerMode,
    transport: ListenerTransport,
    connection_identity: BoundIdentity,
    admission: &dyn HttpIdentityAdmission,
    authentication_permits: Option<&Arc<ConnectionAuthenticationAdmission>>,
    deadline: Option<Instant>,
    cancellation: &dyn AccessCancellation,
) -> Result<BoundIdentity, HttpIdentityFailure> {
    let context = HttpAuthenticationAdmissionContext::new(listener_mode, transport);
    let (subject, presented) = consume_http_identity_evidence(
        request,
        identity,
        listener_mode,
        transport,
        &connection_identity,
        admission,
    )
    .inspect_err(|failure| {
        observe_identity_presentation_failure(admission, context, *failure);
    })?;

    if transport == ListenerTransport::AccessFlow
        || (connection_identity.direct_evidence.is_none()
            && !matches!(
                connection_identity.context.as_ref(),
                IdentityContext::Disabled
            ))
    {
        validate_inherited_identity_presentations(&presented, identity)?;
        return Ok(connection_identity);
    }

    let (proxy_principal, proxy_bearer) = presented
        .proxy_basic
        .map_or((None, None), |(principal, bearer)| {
            (Some(principal), Some(bearer))
        });
    let bearer = match identity.carrier() {
        None => {
            if presented.x_aw_count != 0 {
                return Err(HttpIdentityFailure::Invalid(
                    ListenerIdentityCarrier::XAwIdentityToken,
                ));
            }
            None
        }
        Some(ListenerIdentityCarrier::XAwIdentityToken) => presented.x_aw_bearer,
        Some(ListenerIdentityCarrier::AuthorizationBearer) => presented.authorization_bearer,
        Some(ListenerIdentityCarrier::ProxyAuthorizationBasic) => proxy_bearer,
    };
    if identity.mode() == ListenerIdentityMode::Disabled {
        return Ok(BoundIdentity::disabled());
    }
    if identity.source().is_none() {
        return Ok(BoundIdentity::anonymous());
    }
    let peer_principal = connection_identity
        .direct_evidence
        .as_ref()
        .and_then(|evidence| evidence.peer_principal.clone());
    if identity.source() == Some(crate::ListenerIdentitySource::Token) && bearer.is_none() {
        return if identity.mode() == ListenerIdentityMode::Optional {
            Ok(BoundIdentity::anonymous())
        } else {
            admission.identity_presentation_failed(
                context,
                crate::HttpIdentityPresentationFailure::CallerInvalid,
            );
            Err(HttpIdentityFailure::Required(
                identity.carrier().expect("token source has carrier"),
            ))
        };
    }
    let admitted = admit_http_identity(
        identity,
        bearer,
        peer_principal,
        subject,
        listener_mode,
        transport,
        admission,
        authentication_permits,
        deadline,
        cancellation,
        identity.carrier(),
    )
    .await?;
    if let Some(expected) = proxy_principal
        && admitted
            .context
            .authenticated()
            .is_none_or(|identity| identity.principal().id() != &expected)
    {
        return Err(HttpIdentityFailure::Invalid(
            ListenerIdentityCarrier::ProxyAuthorizationBasic,
        ));
    }
    Ok(admitted)
}

fn identity_failure_response(
    failure: HttpIdentityFailure,
    version: HttpVersion,
    owner: Option<hyper::upgrade::OnUpgrade>,
) -> HandledResponse {
    let (status, body, challenge): (StatusCode, &'static [u8], bool) = match failure {
        HttpIdentityFailure::Forbidden => (StatusCode::FORBIDDEN, b"identity invalid\n", false),
        HttpIdentityFailure::Required(ListenerIdentityCarrier::ProxyAuthorizationBasic) => (
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            b"identity required\n",
            false,
        ),
        HttpIdentityFailure::Invalid(ListenerIdentityCarrier::ProxyAuthorizationBasic) => (
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            b"identity invalid\n",
            false,
        ),
        HttpIdentityFailure::Required(ListenerIdentityCarrier::AuthorizationBearer) => {
            (StatusCode::UNAUTHORIZED, b"identity required\n", true)
        }
        HttpIdentityFailure::Invalid(ListenerIdentityCarrier::AuthorizationBearer) => {
            (StatusCode::UNAUTHORIZED, b"identity invalid\n", true)
        }
        HttpIdentityFailure::Required(ListenerIdentityCarrier::XAwIdentityToken) => {
            (StatusCode::FORBIDDEN, b"identity required\n", false)
        }
        HttpIdentityFailure::Invalid(ListenerIdentityCarrier::XAwIdentityToken) => {
            (StatusCode::FORBIDDEN, b"identity invalid\n", false)
        }
        HttpIdentityFailure::InvalidSubject | HttpIdentityFailure::AmbiguousAuthorization => {
            (StatusCode::BAD_REQUEST, b"invalid request\n", false)
        }
        HttpIdentityFailure::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            b"service unavailable\n",
            false,
        ),
    };
    let mut response = fixed_response(status, version, "text/plain; charset=utf-8", body);
    apply_local_failure_cache_control(&mut response);
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"Access\""),
        );
    }
    if challenge {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    if let Some(owner) = owner {
        response.body_mut().retain_body_owner(Box::new(owner));
    }
    HandledResponse {
        forwarding: None,
        local_failure: None,
        response,
        close_connection: version != HttpVersion::Http2,
        disposition: RequestDisposition::Close,
    }
}

fn claim_ingress_validation(
    request: &mut Request<Incoming>,
    validation: Option<&IngressValidationControl>,
) -> Result<Option<IngressValidationTicket>, Option<hyper::upgrade::OnUpgrade>> {
    let observed = observed_request_disposition(request);
    validation
        .map(|control| control.claim(observed))
        .transpose()
        .map(Option::flatten)
        .map_err(|_| {
            matches!(
                observed,
                Some(
                    crate::http1::IngressRequestKind::Upgrade
                        | crate::http1::IngressRequestKind::Connect
                )
            )
            .then(|| hyper::upgrade::on(request))
        })
}

fn listener_connect_denied(
    method: &http::Method,
    protocol: HttpProtocol,
    connect_policy: Http1ConnectPolicy,
) -> bool {
    method == http::Method::CONNECT
        && (protocol == HttpProtocol::Http2 || connect_policy == Http1ConnectPolicy::Deny)
}

const fn listener_mode_from_ingress(mode: http_access_types::IngressMode) -> ListenerMode {
    match mode {
        http_access_types::IngressMode::ExplicitHttp => ListenerMode::ExplicitHttp,
        http_access_types::IngressMode::TransparentHttp => ListenerMode::TransparentHttp,
        http_access_types::IngressMode::ExplicitHttps
        | http_access_types::IngressMode::ConnectMitmInner => ListenerMode::ExplicitHttps,
        http_access_types::IngressMode::TransparentHttps => ListenerMode::TransparentHttps,
        http_access_types::IngressMode::OriginHttp => ListenerMode::OriginHttp,
        http_access_types::IngressMode::OriginHttps => ListenerMode::OriginHttps,
    }
}

async fn join_h2_tasks(
    mut task_set: H2StreamTaskSet,
) -> Result<(), crate::h2_stream_cancellation::H2StreamTaskError> {
    task_set.shutdown_and_join().await
}

pub(crate) struct HandledResponse {
    pub(crate) response: Response<DownstreamResponseBody>,
    pub(crate) close_connection: bool,
    pub(crate) disposition: RequestDisposition,
    forwarding: Option<ListenerResponseSelection>,
    local_failure: Option<crate::ForwardingLocalResponse>,
}

struct ListenerResponseSelection {
    observation: crate::forwarding_resources::SharedForwardingObservation,
    clock: Arc<dyn crate::Clock>,
}

impl ListenerResponseSelection {
    fn new(forwarding: &StandaloneForwarding) -> Option<Self> {
        forwarding
            .listener_observation()
            .map(|(observation, clock)| {
                observation.begin_listener_response();
                Self { observation, clock }
            })
    }

    fn retain_local(&self, handled: &mut HandledResponse) {
        if let Some(response) = handled.local_failure {
            self.observation
                .note_listener_failure(crate::ForwardingDeliveryOutcome::DeliveryFailed);
            let terminal = crate::downstream_response::local_response_terminal(
                response,
                Arc::clone(&self.clock),
                Some(self.observation.clone()),
            );
            crate::downstream_response::retain_forwarding_terminal(&mut handled.response, terminal);
        }
    }
}

fn apply_response_header_policy<B>(
    response: &mut Response<B>,
    policy: &crate::HttpIngressHeaderPolicy,
) {
    let private_names: Vec<_> = response
        .headers()
        .keys()
        .filter(|name| policy.protects(name.as_str()))
        .cloned()
        .collect();
    for name in private_names {
        response.headers_mut().remove(name);
    }
    if let Some(crate::TrustedLocalHeaders(fields)) = response
        .extensions_mut()
        .remove::<crate::TrustedLocalHeaders>()
    {
        for field in fields {
            // Only an explicitly product-owned name can cross this trusted
            // local-response lane; built-in protection alone grants nothing.
            if policy.owns(field.name().as_str()) {
                let name = http::HeaderName::from_bytes(field.name().as_str().as_bytes())
                    .expect("checked neutral header name is HTTP representable");
                let value = HeaderValue::from_bytes(field.value().as_bytes())
                    .expect("checked neutral header value is HTTP representable");
                response.headers_mut().insert(name, value);
            }
        }
    }
}

fn apply_local_failure_cache_control(response: &mut Response<DownstreamResponseBody>) {
    if response.status().is_client_error() || response.status().is_server_error() {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

impl HandledResponse {
    pub(crate) fn failure(status: StatusCode, version: HttpVersion) -> Self {
        let mut response = empty_response(status, version);
        apply_local_failure_cache_control(&mut response);
        Self {
            response,
            close_connection: version != HttpVersion::Http2,
            disposition: RequestDisposition::Close,
            forwarding: None,
            local_failure: Some(crate::ForwardingLocalResponse::selected(status.as_u16())),
        }
    }

    pub(crate) fn apply_connection_close(&mut self) {
        if self.close_connection && self.response.version() != Version::HTTP_2 {
            self.response
                .headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
        }
    }

    fn forwarding_failure(error: ForwardingError, version: HttpVersion) -> Self {
        let failure = local_failure_response(error);
        let mut response = fixed_response(
            StatusCode::from_u16(failure.status())
                .expect("shared local forwarding status is valid"),
            version,
            "text/plain; charset=utf-8",
            failure.body().as_bytes(),
        );
        apply_local_failure_cache_control(&mut response);
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        }
        Self {
            response,
            close_connection: version != HttpVersion::Http2,
            disposition: RequestDisposition::Close,
            forwarding: None,
            local_failure: Some(failure),
        }
    }
}

struct ConnectDispatch {
    services: SharedHttpServices,
    authority: Arc<ConnectionAuthority>,
    projection: StandaloneIngressProjection,
    identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
    listener_connect_denied: bool,
    config: ListenerConfig,
    shutdown: ConnectionShutdown,
    handoff_tx: mpsc::Sender<ConnectionHandoff>,
    identity_deadline: Option<Instant>,
    authentication_permits: Option<Arc<ConnectionAuthenticationAdmission>>,
    #[cfg(test)]
    connect_tls_preparation_gate: Option<ConnectTlsPreparationGate>,
}

#[cfg(test)]
#[derive(Clone)]
struct ConnectTlsPreparationGate {
    entered: Arc<tokio::sync::Barrier>,
    release: Arc<Notify>,
}

enum ConnectionHandoff {
    Connect(Box<ConnectTunnelPlan>),
    Upgrade(CommittedUpgrade),
}

#[derive(Clone)]
struct UpgradeDispatchContext {
    runtime: Arc<UpgradeRuntime>,
    handoff_tx: mpsc::Sender<ConnectionHandoff>,
    connection_close: Arc<ConnectionClose>,
}

struct ConnectTunnelPlan {
    prepared: PreparedConnectTransport,
    downstream_upgrade: PendingConnectUpgrade,
    publication: tokio::sync::oneshot::Receiver<()>,
    config: ListenerConfig,
    services: SharedHttpServices,
    projection: StandaloneIngressProjection,
    identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
    shutdown: ConnectionShutdown,
    absolute_deadline: Instant,
    resource_admission_request: crate::SharedResourceAdmissionRequestContext,
}

impl ConnectTunnelPlan {
    async fn run(self) -> Result<(), RuntimeError> {
        let Self {
            prepared,
            downstream_upgrade,
            publication,
            config,
            mut services,
            projection,
            identity,
            execution_context,
            mut shutdown,
            absolute_deadline,
            resource_admission_request,
        } = self;
        let lifetime = identity.lifetime.clone();
        let publication = tokio::select! {
            biased;
            () = lifetime.cancelled() => return Ok(()),
            publication = publication => publication,
        };
        if publication.is_err() {
            return Ok(());
        }
        let mut downstream_upgrade = downstream_upgrade.take();
        let upgraded = tokio::select! {
            biased;
            () = shutdown.requested() => return Ok(()),
            () = lifetime.cancelled() => return Ok(()),
            () = tokio::time::sleep_until(absolute_deadline.into()) => return Ok(()),
            result = &mut downstream_upgrade => match result {
                Ok(upgraded) => upgraded,
                Err(_) => return Ok(()),
            },
        };
        let activation_result = {
            let mut activation = Box::pin(prepared.accept(TokioIo::new(upgraded), &mut shutdown));
            tokio::select! {
                biased;
                () = lifetime.cancelled() => return Ok(()),
                selected = &mut activation => selected,
            }
        };
        let selected = match activation_result {
            Ok(selected) => selected,
            Err(ConnectionActivationError::Tls(MitmTlsError::CapacityExceeded(denial))) => {
                services.factory.resource_admission_denied(
                    SharedResourceAdmissionContext::new(config.mode(), config.transport())
                        .with_request(resource_admission_request),
                    SharedResourceAdmissionDenial::Mitm(denial),
                );
                return Ok(());
            }
            Err(
                ConnectionActivationError::Shutdown
                | ConnectionActivationError::DeadlineExceeded
                | ConnectionActivationError::Transport
                | ConnectionActivationError::Tls(_)
                | ConnectionActivationError::TlsSni { .. },
            ) => return Ok(()),
            Err(ConnectionActivationError::Invariant) => {
                return Err(RuntimeError::ServiceFailure);
            }
        };
        services.connect_mitm_tls = None;
        let end = serve_selected_connection(
            selected,
            config,
            services,
            ConnectionClientFacts {
                projection,
                identity: identity.clone(),
                execution_context,
            },
            shutdown,
            Some(identity.lifetime),
        )
        .await;
        if end == ConnectionEnd::InternalFailure {
            Err(RuntimeError::ServiceFailure)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone)]
struct PendingConnectUpgrade(Arc<std::sync::Mutex<Option<hyper::upgrade::OnUpgrade>>>);

impl PendingConnectUpgrade {
    fn new(downstream_upgrade: hyper::upgrade::OnUpgrade) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(downstream_upgrade))))
    }

    fn take(&self) -> hyper::upgrade::OnUpgrade {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("CONNECT upgrade ownership is transferred exactly once")
    }
}

struct ConnectPublicationGuard {
    _downstream_upgrade: PendingConnectUpgrade,
    release: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for ConnectPublicationGuard {
    fn drop(&mut self) {
        if let Some(publication) = self.release.take() {
            let _ = publication.send(());
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_connect_request<B>(
    dispatch: ConnectDispatch,
    request: Request<B>,
    validation_ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse
where
    B: ConnectIngressBody,
{
    let ConnectDispatch {
        services,
        authority,
        projection,
        identity,
        execution_context,
        listener_connect_denied,
        config,
        mut shutdown,
        handoff_tx,
        identity_deadline,
        authentication_permits,
        #[cfg(test)]
        connect_tls_preparation_gate,
    } = dispatch;
    let ConnectApproval {
        target,
        downstream_upgrade,
        version,
        identity,
        resource_admission_request,
    } = match evaluate_connect_request(
        &services,
        &authority,
        projection.clone(),
        config.mode(),
        config.transport(),
        listener_connect_denied,
        config.identity(),
        identity,
        execution_context.clone(),
        identity_deadline,
        &HttpRequestCancellation::new(shutdown.clone()),
        authentication_permits.as_ref(),
        request,
    )
    .await
    {
        Ok(approval) => approval,
        Err(response) => return response,
    };
    let Some(connect_mitm_tls) = services.connect_mitm_tls.as_deref() else {
        return failure_with_body_owner(
            StatusCode::SERVICE_UNAVAILABLE,
            version,
            Some(downstream_upgrade),
        );
    };
    let Some(absolute_deadline) =
        Instant::now().checked_add(config.limits().request_header_timeout())
    else {
        return failure_with_body_owner(
            StatusCode::INTERNAL_SERVER_ERROR,
            version,
            Some(downstream_upgrade),
        );
    };
    let prepared = match tokio::select! {
        biased;
        () = identity.lifetime.cancelled() => {
            return identity_failure_response(
                HttpIdentityFailure::Unavailable,
                version,
                Some(downstream_upgrade),
            );
        }
        prepared = async {
            #[cfg(test)]
            if let Some(gate) = connect_tls_preparation_gate {
                gate.entered.wait().await;
                gate.release.notified().await;
            }
            prepare_connect_tls(
                connect_mitm_tls,
                &target,
                absolute_deadline,
                &mut shutdown,
            )
            .await
        } => prepared,
    } {
        Ok(prepared) => prepared,
        Err(error) => {
            if let ConnectionActivationError::Tls(MitmTlsError::CapacityExceeded(denial)) = error {
                services.factory.resource_admission_denied(
                    SharedResourceAdmissionContext::new(config.mode(), config.transport())
                        .with_request(resource_admission_request.clone()),
                    SharedResourceAdmissionDenial::Mitm(denial),
                );
            }
            return failure_with_body_owner(
                if error == ConnectionActivationError::DeadlineExceeded {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                },
                version,
                Some(downstream_upgrade),
            );
        }
    };
    if identity.lifetime.is_cancelled() {
        return identity_failure_response(
            HttpIdentityFailure::Unavailable,
            version,
            Some(downstream_upgrade),
        );
    }
    let Ok(permit) = handoff_tx.try_reserve() else {
        return failure_with_body_owner(
            StatusCode::SERVICE_UNAVAILABLE,
            version,
            Some(downstream_upgrade),
        );
    };
    if connect_validation_failed(validation_ticket) {
        drop(permit);
        return failure_with_body_owner(
            StatusCode::INTERNAL_SERVER_ERROR,
            version,
            Some(downstream_upgrade),
        );
    }
    if identity.lifetime.is_cancelled() {
        drop(permit);
        return identity_failure_response(
            HttpIdentityFailure::Unavailable,
            version,
            Some(downstream_upgrade),
        );
    }
    let (publication_tx, publication_rx) = tokio::sync::oneshot::channel();
    let downstream_upgrade = PendingConnectUpgrade::new(downstream_upgrade);
    let tunnel = ConnectTunnelPlan {
        prepared,
        downstream_upgrade: downstream_upgrade.clone(),
        publication: publication_rx,
        config,
        services,
        projection,
        identity,
        execution_context,
        shutdown,
        absolute_deadline,
        resource_admission_request,
    };
    if tunnel.identity.lifetime.is_cancelled() {
        drop(permit);
        return identity_failure_response(
            HttpIdentityFailure::Unavailable,
            version,
            Some(downstream_upgrade.take()),
        );
    }
    permit.send(ConnectionHandoff::Connect(Box::new(tunnel)));
    connect_success_response(publication_tx, downstream_upgrade)
}

fn connect_validation_failed(ticket: &mut Option<IngressValidationTicket>) -> bool {
    ticket
        .take()
        .is_some_and(|ticket| ticket.resolve(RequestDisposition::SwitchProtocol).is_err())
}

fn connect_success_response(
    publication_tx: tokio::sync::oneshot::Sender<()>,
    downstream_upgrade: PendingConnectUpgrade,
) -> HandledResponse {
    let mut response = empty_response(StatusCode::OK, HttpVersion::Http11);
    response
        .body_mut()
        .retain_body_owner(Box::new(ConnectPublicationGuard {
            _downstream_upgrade: downstream_upgrade,
            release: Some(publication_tx),
        }));
    HandledResponse {
        forwarding: None,
        local_failure: None,
        response,
        close_connection: false,
        disposition: RequestDisposition::SwitchProtocol,
    }
}

struct ConnectApproval {
    target: CanonicalConnectTarget,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
    version: HttpVersion,
    identity: BoundIdentity,
    resource_admission_request: crate::SharedResourceAdmissionRequestContext,
}

enum ConnectPrepublication {
    Approved(crate::SharedResourceAdmissionRequestContext),
    Local(Box<crate::RuntimeResponse>),
    Rejected(StatusCode),
}

#[cfg(test)]
#[derive(Clone)]
struct ConnectHeaderLimitPassMarker(Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
fn observe_connect_header_limit_pass<B>(request: &Request<B>) {
    if let Some(marker) = request.extensions().get::<ConnectHeaderLimitPassMarker>() {
        marker.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn serve_local_request<B: ConnectIngressBody>(
    service: &dyn crate::OriginService,
    url: &http_access_types::CanonicalUrl,
    mode: http_access_types::IngressMode,
    peer: std::net::SocketAddr,
    version: HttpVersion,
    request: Request<B>,
) -> HandledResponse {
    use http::header::{
        CONTENT_ENCODING, CONTENT_TYPE, EXPECT, ORIGIN, TRAILER, TRANSFER_ENCODING,
    };

    let (parts, body) = request.into_parts();
    let fields = parts.headers;
    let invalid = || HandledResponse::failure(StatusCode::BAD_REQUEST, version);
    let Ok(metadata) = body_metadata(parts.version, &fields) else {
        return invalid();
    };
    let Ok(method) = HttpMethod::new(parts.method.as_str()) else {
        return invalid();
    };
    if validate_request_fact_shape(mode, version, &method, url.clone(), metadata, None).is_err()
        || [AUTHORIZATION, ORIGIN, CONTENT_TYPE]
            .iter()
            .any(|name| fields.get_all(name).iter().nth(1).is_some())
    {
        return invalid();
    }
    let Ok(content_length) = crate::concrete_http::facts::single_content_length(&fields) else {
        return invalid();
    };
    let mut body = body.into_standalone_ingress();
    let mut consumed = body.is_end_stream();
    if consumed && content_length.is_some_and(|len| len > 0) {
        return invalid();
    }
    let response = service
        .handle(crate::OriginServiceRequest {
            method: parts.method.as_str(),
            url,
            version,
            peer,
            authorization: fields.get(AUTHORIZATION).map(HeaderValue::as_bytes),
            origin: fields.get(ORIGIN).map(HeaderValue::as_bytes),
            content_type: fields.get(CONTENT_TYPE).map(HeaderValue::as_bytes),
            content_length,
            chunked: fields.contains_key(TRANSFER_ENCODING),
            content_encoded: fields.contains_key(CONTENT_ENCODING),
            expect: fields.contains_key(EXPECT),
            trailer_declared: fields.contains_key(TRAILER),
            end_stream: consumed,
            body: Some(&mut body),
            consumed: &mut consumed,
        })
        .await;
    let Some(response) = crate::downstream_response::origin_response(
        response,
        version,
        parts.method == http::Method::HEAD,
    ) else {
        return HandledResponse::failure(StatusCode::INTERNAL_SERVER_ERROR, version);
    };
    let close_connection = version != HttpVersion::Http2 && !consumed;
    HandledResponse {
        response,
        close_connection,
        disposition: if close_connection {
            RequestDisposition::Close
        } else {
            RequestDisposition::ContinueHttp
        },
        forwarding: None,
        local_failure: None,
    }
}

// Local failures retain downstream body and upgrade ownership and are returned
// immediately to the connection task; boxing would add an allocation without
// reducing retained state.
#[allow(
    clippy::result_large_err,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
async fn evaluate_connect_request<B>(
    services: &SharedHttpServices,
    authority: &ConnectionAuthority,
    projection: StandaloneIngressProjection,
    listener_mode: ListenerMode,
    listener_transport: ListenerTransport,
    listener_connect_denied: bool,
    identity_contract: ListenerIdentityContract,
    connection_identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
    identity_deadline: Option<Instant>,
    cancellation: &dyn AccessCancellation,
    authentication_permits: Option<&Arc<ConnectionAuthenticationAdmission>>,
    mut request: Request<B>,
) -> Result<ConnectApproval, HandledResponse>
where
    B: ConnectIngressBody,
{
    let trailer_declaration = request.headers().contains_key("trailer");
    let fallback_version = neutral_version(request.version()).unwrap_or(HttpVersion::Http11);
    let downstream_upgrade = hyper::upgrade::on(&mut request);
    if request_header_field_limit_exceeded(request.headers().len()) {
        return Err(reject_connect(
            StatusCode::BAD_REQUEST,
            fallback_version,
            downstream_upgrade,
        ));
    }
    let identity = match authenticate_http_request(
        &mut request,
        identity_contract,
        listener_mode,
        listener_transport,
        connection_identity,
        services.http_bearer_admission.as_ref(),
        authentication_permits,
        identity_deadline,
        cancellation,
    )
    .await
    {
        Ok(identity) => identity,
        Err(failure) => {
            return Err(identity_failure_response(
                failure,
                fallback_version,
                Some(downstream_upgrade),
            ));
        }
    };
    #[cfg(test)]
    observe_connect_header_limit_pass(&request);
    let ingress_mode = authority.request_evidence().ingress_mode;
    let rejection_listener_mode = listener_mode_from_ingress(ingress_mode);
    if !matches!(
        ingress_mode,
        http_access_types::IngressMode::ExplicitHttp
            | http_access_types::IngressMode::ExplicitHttps
    ) {
        services.factory.pre_policy_request_rejected(
            SharedPrePolicyRejectionContext::new(
                rejection_listener_mode,
                listener_transport,
                HttpMethod::new(request.method().as_str()).ok(),
                projection,
                IdentityAttribution::from(identity.context.as_ref()),
                execution_context,
            ),
            SharedPrePolicyRejection::RequestTarget(
                SharedRequestTargetRejection::RequestTargetForm,
            ),
        );
        return Err(reject_connect(
            StatusCode::BAD_REQUEST,
            fallback_version,
            downstream_upgrade,
        ));
    }
    let target = match reconcile_connect_outer_request(&mut request) {
        Ok(target) => target,
        Err(error) => {
            let rejection =
                SharedPrePolicyRejection::RequestTarget(request_target_rejection(error));
            services.factory.pre_policy_request_rejected(
                SharedPrePolicyRejectionContext::new(
                    rejection_listener_mode,
                    listener_transport,
                    HttpMethod::new(request.method().as_str()).ok(),
                    projection.clone(),
                    IdentityAttribution::from(identity.context.as_ref()),
                    execution_context.clone(),
                ),
                rejection,
            );
            return Err(reject_connect(
                StatusCode::BAD_REQUEST,
                fallback_version,
                downstream_upgrade,
            ));
        }
    };
    let Some((evidence, metadata)) = validate_connect_request_head(authority, &request) else {
        return Err(reject_connect(
            StatusCode::BAD_REQUEST,
            fallback_version,
            downstream_upgrade,
        ));
    };
    let sanitized =
        sanitize_untrusted_connect_ingress_request_with_upgrade(request, downstream_upgrade)
            .map_err(|(_, downstream_upgrade)| {
                failure_with_body_owner(
                    StatusCode::BAD_REQUEST,
                    fallback_version,
                    Some(downstream_upgrade),
                )
            })?;
    let (_parts, body, head, downstream_upgrade) = sanitized.into_parts();
    let version = head.ingress_version();
    let Ok(ingress) = prepare_connect_ingress(ConnectIngressPreparation {
        trailer_declaration,
        header_policy: services.http_bearer_admission.ingress_header_policy(),
        evidence,
        metadata,
        target: &target,
        head: &head,
        body,
        projection,
        listener_transport,
        listener_connect_denied,
        identity: identity.clone(),
        execution_context,
    }) else {
        return Err(reject_connect(
            StatusCode::BAD_REQUEST,
            version,
            downstream_upgrade,
        ));
    };
    let ingress = ingress.with_authentication_permits(
        authentication_permits.map(|budget| Arc::clone(&budget.permits)),
    );
    let prepared = match tokio::select! {
        biased;
        () = identity.lifetime.cancelled() => {
            return Err(identity_failure_response(
                HttpIdentityFailure::Unavailable,
                version,
                Some(downstream_upgrade),
            ));
        }
        prepared = services.factory.prepare(ingress) => prepared,
    } {
        Ok(prepared) => prepared,
        Err(error) => {
            return Err(reject_connect_preparation(
                error,
                version,
                downstream_upgrade,
            ));
        }
    };
    let prepublication = tokio::select! {
        biased;
        () = identity.lifetime.cancelled() => {
            return Err(identity_failure_response(
                HttpIdentityFailure::Unavailable,
                version,
                Some(downstream_upgrade),
            ));
        }
        prepublication = async move {
            let StandaloneTerminal::Local {
                mut response,
                close_connection,
            } = prepared.execute().await
            else {
                return ConnectPrepublication::Rejected(StatusCode::INTERNAL_SERVER_ERROR);
            };
            if response.status() != StatusCode::OK.as_u16() {
                return ConnectPrepublication::Local(response);
            }
            if listener_connect_denied {
                return ConnectPrepublication::Rejected(StatusCode::FORBIDDEN);
            }
            let resource_admission_request = response.take_resource_admission_request();
            if close_connection || !validate_empty_connect_success(&mut response).await {
                return ConnectPrepublication::Rejected(StatusCode::INTERNAL_SERVER_ERROR);
            }
            resource_admission_request.map_or(
                ConnectPrepublication::Rejected(StatusCode::INTERNAL_SERVER_ERROR),
                ConnectPrepublication::Approved,
            )
        } => prepublication,
    };
    match prepublication {
        ConnectPrepublication::Approved(resource_admission_request) => Ok(ConnectApproval {
            target,
            downstream_upgrade,
            version,
            identity,
            resource_admission_request,
        }),
        ConnectPrepublication::Local(response) => Err(connect_local_response_with_owner(
            *response,
            head.method(),
            version,
            downstream_upgrade,
            identity.lifetime.clone(),
        )
        .await),
        ConnectPrepublication::Rejected(status) => {
            Err(reject_connect(status, version, downstream_upgrade))
        }
    }
}

trait ConnectIngressBody: http_body::Body + Send + Unpin + 'static {
    fn into_standalone_ingress(self) -> StandaloneIngressBody;
}

impl ConnectIngressBody for Incoming {
    fn into_standalone_ingress(self) -> StandaloneIngressBody {
        StandaloneIngressBody::from_concrete(self)
    }
}

#[cfg(test)]
impl ConnectIngressBody for crate::test_body::TestBody {
    fn into_standalone_ingress(self) -> StandaloneIngressBody {
        StandaloneIngressBody::from_test_body(self)
    }
}

struct ConnectIngressPreparation<'a, B> {
    trailer_declaration: bool,
    header_policy: crate::HttpIngressHeaderPolicy,
    evidence: ConnectionAuthorityEvidence<'a>,
    metadata: BodyMetadata,
    target: &'a CanonicalConnectTarget,
    head: &'a crate::SanitizedConnectRequestHead,
    body: B,
    projection: StandaloneIngressProjection,
    listener_transport: ListenerTransport,
    listener_connect_denied: bool,
    identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
}

fn prepare_connect_ingress<B>(
    preparation: ConnectIngressPreparation<'_, B>,
) -> Result<StandaloneIngress, RuntimeError>
where
    B: ConnectIngressBody,
{
    let ConnectIngressPreparation {
        trailer_declaration,
        header_policy,
        evidence,
        metadata,
        target,
        head,
        body,
        projection,
        listener_transport,
        listener_connect_denied,
        identity,
        execution_context,
    } = preparation;
    let shape = validate_request_fact_shape(
        evidence.ingress_mode,
        head.ingress_version(),
        head.method(),
        target.url().clone(),
        metadata,
        None,
    )
    .map_err(|_| RuntimeError::InvalidInput)?;
    let facts = shape
        .into_private_facts()
        .map_err(|_| RuntimeError::InvalidInput)?;
    StandaloneIngress::new(
        facts,
        StandaloneIngressContext::new(
            projection,
            listener_transport,
            listener_connect_denied,
            Arc::clone(&identity.context),
            identity.identity_provenance.clone(),
            identity.lifetime.clone(),
            execution_context,
        ),
        body.into_standalone_ingress()
            .with_header_policy(header_policy)
            .with_trailer_declaration(trailer_declaration),
        head.headers().to_vec(),
    )
}

fn reject_connect(
    status: StatusCode,
    version: HttpVersion,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
) -> HandledResponse {
    failure_with_body_owner(status, version, Some(downstream_upgrade))
}

fn reject_connect_preparation(
    error: RuntimeError,
    version: HttpVersion,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
) -> HandledResponse {
    reject_connect(
        preparation_failure_status(error),
        version,
        downstream_upgrade,
    )
}

async fn connect_local_response_with_owner(
    response: crate::RuntimeResponse,
    method: &HttpMethod,
    version: HttpVersion,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
    identity_lifetime: HttpIdentityLifetime,
) -> HandledResponse {
    let downstream_owner = Some(Box::new(downstream_upgrade) as Box<dyn Send>);
    match local_response_with_identity(
        response,
        method,
        version,
        identity_lifetime,
        None,
        downstream_owner,
    )
    .await
    {
        Ok(response) => HandledResponse {
            forwarding: None,
            local_failure: None,
            response,
            close_connection: true,
            disposition: RequestDisposition::Close,
        },
        Err(IdentityLocalResponseFailure::Cancelled(owner)) => {
            cancelled_local_response(version, owner)
        }
        Err(IdentityLocalResponseFailure::Conversion(owner)) => {
            failure_with_opaque_body_owner(StatusCode::INTERNAL_SERVER_ERROR, version, owner)
        }
    }
}

enum IdentityLocalResponseFailure {
    Cancelled(Option<Box<dyn Send>>),
    Conversion(Option<Box<dyn Send>>),
}

async fn local_response_with_identity(
    response: crate::RuntimeResponse,
    method: &HttpMethod,
    version: HttpVersion,
    identity_lifetime: HttpIdentityLifetime,
    close: Option<Arc<ConnectionClose>>,
    mut owner: Option<Box<dyn Send>>,
) -> Result<Response<DownstreamResponseBody>, IdentityLocalResponseFailure> {
    let mut final_owner = response.final_owner_handle();
    let conversion = local_response(response, method, version);
    tokio::pin!(conversion);
    let mut response = if identity_lifetime.is_unbounded() {
        conversion.await.map_err(|_| {
            IdentityLocalResponseFailure::Conversion(combine_opaque_owners(
                owner.take(),
                final_owner.take(),
            ))
        })?
    } else {
        tokio::select! {
            biased;
            () = identity_lifetime.cancelled() => {
                if let Some(stream) = H2StreamCancellation::current() {
                    stream.cancel();
                    tokio::task::yield_now().await;
                } else if let Some(close) = close.as_ref() {
                    close.close();
                }
                return Err(IdentityLocalResponseFailure::Cancelled(combine_opaque_owners(
                    owner.take(),
                    final_owner.take(),
                )));
            }
            result = &mut conversion => {
                result.map_err(|_| {
                    IdentityLocalResponseFailure::Conversion(combine_opaque_owners(
                        owner.take(),
                        final_owner.take(),
                    ))
                })?
            }
        }
    };
    apply_local_failure_cache_control(&mut response);
    drop(final_owner.take());
    if let Some(owner) = owner.take() {
        response.body_mut().retain_body_owner(owner);
    }
    if !identity_lifetime.is_unbounded() {
        let stream_cancellation = H2StreamCancellation::current();
        let response_cancellation = stream_cancellation
            .is_none()
            .then(H1ResponseCancellation::new);
        if let Some(cancellation) = response_cancellation.clone() {
            response.body_mut().set_h1_cancellation(cancellation);
        }
        response
            .body_mut()
            .retain_body_owner(Box::new(IdentityResponseGuard::new(
                identity_lifetime,
                close,
                stream_cancellation,
                response_cancellation,
            )));
    }
    Ok(response)
}

fn combine_opaque_owners(
    left: Option<Box<dyn Send>>,
    right: Option<Box<dyn Send>>,
) -> Option<Box<dyn Send>> {
    match (left, right) {
        (Some(left), Some(right)) => Some(Box::new((left, right))),
        (Some(owner), None) | (None, Some(owner)) => Some(owner),
        (None, None) => None,
    }
}

fn cancelled_local_response(version: HttpVersion, owner: Option<Box<dyn Send>>) -> HandledResponse {
    let mut handled =
        failure_with_opaque_body_owner(StatusCode::SERVICE_UNAVAILABLE, version, owner);
    if version != HttpVersion::Http2 {
        let cancellation = H1ResponseCancellation::new();
        handled
            .response
            .body_mut()
            .set_h1_cancellation(cancellation.clone());
        cancellation.cancel();
    }
    handled
}

fn validate_connect_request_head<'a, B: http_body::Body>(
    authority: &'a ConnectionAuthority,
    request: &Request<B>,
) -> Option<(ConnectionAuthorityEvidence<'a>, BodyMetadata)> {
    let evidence = authority.request_evidence();
    if !matches!(
        evidence.ingress_mode,
        http_access_types::IngressMode::ExplicitHttp
            | http_access_types::IngressMode::ExplicitHttps
    ) {
        return None;
    }
    let metadata = body_metadata(request.version(), request.headers()).ok()?;
    if !matches!(
        metadata.framing(),
        BodyFraming::None | BodyFraming::ContentLength(0)
    ) || !http_body::Body::is_end_stream(request.body())
    {
        return None;
    }
    Some((evidence, metadata))
}

async fn validate_empty_connect_success(response: &mut crate::RuntimeResponse) -> bool {
    if !response.headers().is_empty() {
        return false;
    }
    if !matches!(
        std::future::poll_fn(|context| response.poll_body_chunk(context)).await,
        Ok(None)
    ) {
        return false;
    }
    std::future::poll_fn(|context| response.poll_trailers(context))
        .await
        .is_ok_and(|trailers| trailers.is_none())
}

struct RequestDispatch<'a> {
    factory: &'a dyn StandaloneRequestFactory,
    http_bearer_admission: &'a dyn HttpIdentityAdmission,
    authentication_permits: Option<Arc<ConnectionAuthenticationAdmission>>,
    authority: ConnectionAuthorityEvidence<'a>,
    projection: StandaloneIngressProjection,
    connection_identity: BoundIdentity,
    execution_context: Option<ExecutionContext>,
    listener_transport: ListenerTransport,
    listener_connect_denied: bool,
    identity: ListenerIdentityContract,
    identity_deadline: Option<Instant>,
    cancellation: HttpRequestCancellation,
    upgrade_context: Option<UpgradeDispatchContext>,
}

struct PreparedRequestDispatch {
    prepared: PreparedStandaloneRequest,
    identity_lifetime: HttpIdentityLifetime,
    downstream_method: HttpMethod,
    downstream_version: HttpVersion,
    downstream_upgrade: Option<hyper::upgrade::OnUpgrade>,
    upgrade_context: Option<UpgradeDispatchContext>,
}

async fn dispatch_request<B>(
    dispatch: RequestDispatch<'_>,
    request: Request<B>,
    validation_ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse
where
    B: ConnectIngressBody,
{
    match prepare_request_dispatch(dispatch, request).await {
        Ok(prepared) => Box::pin(execute_prepared_request(prepared, validation_ticket)).await,
        Err(response) => response,
    }
}

const fn request_header_field_limit_exceeded(field_count: usize) -> bool {
    field_count > MAX_HEADER_FIELDS
}

fn request_header_field_limit_failure(
    version: HttpVersion,
    owner: Option<hyper::upgrade::OnUpgrade>,
) -> HandledResponse {
    failure_with_body_owner(StatusCode::BAD_REQUEST, version, owner)
}

const fn authority_request_target_rejection(error: AuthorityError) -> SharedRequestTargetRejection {
    match error {
        AuthorityError::InvalidRequestTarget(error) => {
            SharedRequestTargetRejection::InvalidUrl(error)
        }
        AuthorityError::RequestTargetForm => SharedRequestTargetRejection::RequestTargetForm,
        AuthorityError::SchemeMismatch => SharedRequestTargetRejection::SchemeMismatch,
        AuthorityError::MissingAuthority => SharedRequestTargetRejection::MissingAuthority,
        AuthorityError::MissingHost => SharedRequestTargetRejection::MissingHost,
        AuthorityError::DuplicateHost => SharedRequestTargetRejection::DuplicateHost,
        AuthorityError::InvalidAuthority => SharedRequestTargetRejection::InvalidAuthority,
        AuthorityError::AuthorityMismatch => SharedRequestTargetRejection::AuthorityMismatch,
        AuthorityError::TlsServerNameMismatch => {
            SharedRequestTargetRejection::TlsServerNameMismatch
        }
        AuthorityError::OuterConnectMismatch => SharedRequestTargetRejection::OuterConnectMismatch,
        AuthorityError::DestinationPortMismatch => {
            SharedRequestTargetRejection::DestinationPortMismatch
        }
        AuthorityError::MissingConnectPort => SharedRequestTargetRejection::MissingConnectPort,
        AuthorityError::UnsupportedConnectVersion => {
            SharedRequestTargetRejection::UnsupportedConnectVersion
        }
        AuthorityError::ConnectMethod => SharedRequestTargetRejection::ConnectMethod,
        AuthorityError::MissingSni => SharedRequestTargetRejection::MissingSni,
        AuthorityError::InvalidDestinationPort => {
            SharedRequestTargetRejection::InvalidDestinationPort
        }
    }
}

const fn request_target_rejection(error: AuthorityAdapterError) -> SharedRequestTargetRejection {
    match error {
        AuthorityAdapterError::Reconciliation(error) => authority_request_target_rejection(error),
        AuthorityAdapterError::UnsupportedHttpVersion => {
            SharedRequestTargetRejection::UnsupportedHttpVersion
        }
        AuthorityAdapterError::MissingHttp2PseudoField => {
            SharedRequestTargetRejection::MissingHttp2PseudoField
        }
        AuthorityAdapterError::InvalidHostField => SharedRequestTargetRejection::InvalidHostField,
        AuthorityAdapterError::CanonicalUri => SharedRequestTargetRejection::CanonicalUri,
        AuthorityAdapterError::CanonicalHostField => {
            SharedRequestTargetRejection::CanonicalHostField
        }
    }
}

// Local failures retain downstream body and upgrade ownership and are returned
// immediately by dispatch_request; boxing would add an allocation without
// reducing retained state.
#[allow(clippy::result_large_err, clippy::too_many_lines)]
async fn prepare_request_dispatch<B>(
    dispatch: RequestDispatch<'_>,
    mut request: Request<B>,
) -> Result<PreparedRequestDispatch, HandledResponse>
where
    B: ConnectIngressBody,
{
    let RequestDispatch {
        factory,
        http_bearer_admission,
        authentication_permits,
        authority,
        projection,
        connection_identity,
        execution_context,
        listener_transport,
        listener_connect_denied,
        identity,
        identity_deadline,
        cancellation,
        upgrade_context,
    } = dispatch;
    let trailer_declaration = request.headers().contains_key("trailer");
    let ingress_header_policy = http_bearer_admission
        .ingress_header_policy()
        .for_identity(identity);
    let fallback_version = neutral_version(request.version()).unwrap_or(HttpVersion::Http11);
    let downstream_upgrade = (observed_request_disposition(&request)
        == Some(crate::http1::IngressRequestKind::Upgrade))
    .then(|| hyper::upgrade::on(&mut request));
    if request_header_field_limit_exceeded(request.headers().len()) {
        return Err(request_header_field_limit_failure(
            fallback_version,
            downstream_upgrade,
        ));
    }
    if matches!(
        authority.ingress_mode,
        http_access_types::IngressMode::OriginHttp | http_access_types::IngressMode::OriginHttps
    ) && let Some(service) = factory.origin_service()
        && let Ok(target) = crate::concrete_http::authority::check_request(
            &request,
            authority.ingress_mode,
            authority.connect_authority,
            authority.sni,
            authority.destination_port,
        )
        && service.claims(target.url())
    {
        if downstream_upgrade.is_some() || request.headers().contains_key(UPGRADE) {
            return Err(failure_with_body_owner(
                StatusCode::BAD_REQUEST,
                fallback_version,
                downstream_upgrade,
            ));
        }
        return Err(Box::pin(serve_local_request(
            service,
            target.url(),
            authority.ingress_mode,
            projection.client(),
            fallback_version,
            request,
        ))
        .await);
    }
    let identity = match authenticate_http_request(
        &mut request,
        identity,
        listener_mode_from_ingress(authority.ingress_mode),
        listener_transport,
        connection_identity,
        http_bearer_admission,
        authentication_permits.as_ref(),
        identity_deadline,
        &cancellation,
    )
    .await
    {
        Ok(identity) => identity,
        Err(failure) => {
            return Err(identity_failure_response(
                failure,
                fallback_version,
                downstream_upgrade,
            ));
        }
    };
    let Ok(metadata) = body_metadata(request.version(), request.headers()) else {
        return Err(failure_with_body_owner(
            StatusCode::BAD_REQUEST,
            fallback_version,
            downstream_upgrade,
        ));
    };
    let target = match reconcile_request(
        &mut request,
        authority.ingress_mode,
        authority.connect_authority,
        authority.sni,
        authority.destination_port,
    ) {
        Ok(target) => target,
        Err(error) => {
            let rejection =
                SharedPrePolicyRejection::RequestTarget(request_target_rejection(error));
            factory.pre_policy_request_rejected(
                SharedPrePolicyRejectionContext::new(
                    listener_mode_from_ingress(authority.ingress_mode),
                    listener_transport,
                    HttpMethod::new(request.method().as_str()).ok(),
                    projection.clone(),
                    IdentityAttribution::from(identity.context.as_ref()),
                    execution_context.clone(),
                ),
                rejection,
            );
            return Err(failure_with_body_owner(
                StatusCode::BAD_REQUEST,
                fallback_version,
                downstream_upgrade,
            ));
        }
    };
    let sanitized = sanitize_untrusted_ingress_request_with_upgrade(request, downstream_upgrade)
        .map_err(|(_, downstream_upgrade)| {
            failure_with_body_owner(
                StatusCode::BAD_REQUEST,
                fallback_version,
                downstream_upgrade,
            )
        })?;
    let (_parts, body, head, downstream_upgrade) = sanitized.into_parts();
    let downstream_method = head.method().clone();
    let downstream_version = head.ingress_version();
    let Ok(shape) = validate_request_fact_shape(
        authority.ingress_mode,
        downstream_version,
        &downstream_method,
        target.url().clone(),
        metadata,
        head.upgrade_protocol(),
    ) else {
        return Err(failure_with_body_owner(
            StatusCode::BAD_REQUEST,
            downstream_version,
            downstream_upgrade,
        ));
    };
    let Ok(facts) = shape.into_private_facts() else {
        return Err(failure_with_body_owner(
            StatusCode::BAD_REQUEST,
            downstream_version,
            downstream_upgrade,
        ));
    };
    let Ok(ingress) = StandaloneIngress::new(
        facts,
        StandaloneIngressContext::new(
            projection,
            listener_transport,
            listener_connect_denied,
            Arc::clone(&identity.context),
            identity.identity_provenance.clone(),
            identity.lifetime.clone(),
            execution_context,
        ),
        body.into_standalone_ingress()
            .with_header_policy(ingress_header_policy)
            .with_trailer_declaration(trailer_declaration),
        head.headers().to_vec(),
    ) else {
        return Err(failure_with_body_owner(
            StatusCode::BAD_REQUEST,
            downstream_version,
            downstream_upgrade,
        ));
    };
    let ingress = ingress.with_authentication_permits(
        authentication_permits
            .as_ref()
            .map(|budget| Arc::clone(&budget.permits)),
    );
    let prepared = match tokio::select! {
        biased;
        () = identity.lifetime.cancelled() => {
            return Err(identity_failure_response(
                HttpIdentityFailure::Unavailable,
                downstream_version,
                downstream_upgrade,
            ));
        }
        prepared = factory.prepare(ingress) => prepared,
    } {
        Ok(prepared) => prepared,
        Err(error) => {
            return Err(factory_failure(
                error,
                downstream_version,
                downstream_upgrade,
            ));
        }
    };
    Ok(PreparedRequestDispatch {
        prepared,
        identity_lifetime: identity.lifetime,
        downstream_method,
        downstream_version,
        downstream_upgrade,
        upgrade_context,
    })
}

const fn preparation_failure_status(error: RuntimeError) -> StatusCode {
    match error {
        RuntimeError::RequestRejected => StatusCode::BAD_REQUEST,
        RuntimeError::IdentityUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn factory_failure(
    error: RuntimeError,
    version: HttpVersion,
    owner: Option<hyper::upgrade::OnUpgrade>,
) -> HandledResponse {
    failure_with_body_owner(preparation_failure_status(error), version, owner)
}

async fn execute_prepared_request(
    prepared: PreparedRequestDispatch,
    validation_ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse {
    let PreparedRequestDispatch {
        prepared,
        identity_lifetime,
        downstream_method,
        downstream_version,
        downstream_upgrade,
        upgrade_context,
    } = prepared;
    let terminal = tokio::select! {
        biased;
        () = identity_lifetime.cancelled() => {
            return identity_failure_response(
                HttpIdentityFailure::Unavailable,
                downstream_version,
                downstream_upgrade,
            );
        }
        terminal = prepared.execute() => terminal,
    };
    match terminal {
        StandaloneTerminal::Local {
            response,
            close_connection,
        } => {
            let owner = downstream_upgrade.map(|upgrade| Box::new(upgrade) as Box<dyn Send>);
            match local_response_with_identity(
                *response,
                &downstream_method,
                downstream_version,
                identity_lifetime,
                upgrade_context
                    .as_ref()
                    .map(|context| Arc::clone(&context.connection_close)),
                owner,
            )
            .await
            {
                Ok(response) => HandledResponse {
                    forwarding: None,
                    local_failure: None,
                    response,
                    close_connection,
                    disposition: if close_connection {
                        RequestDisposition::Close
                    } else {
                        RequestDisposition::ContinueHttp
                    },
                },
                Err(IdentityLocalResponseFailure::Cancelled(owner)) => {
                    cancelled_local_response(downstream_version, owner)
                }
                Err(IdentityLocalResponseFailure::Conversion(owner)) => {
                    failure_with_opaque_body_owner(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        downstream_version,
                        owner,
                    )
                }
            }
        }
        StandaloneTerminal::Forward(forwarding) => {
            Box::pin(dispatch_forwarding_request(
                forwarding,
                downstream_method,
                downstream_version,
                downstream_upgrade,
                upgrade_context,
                identity_lifetime,
                validation_ticket,
            ))
            .await
        }
    }
}

async fn dispatch_forwarding_request(
    forwarding: Box<StandaloneForwarding>,
    downstream_method: HttpMethod,
    downstream_version: HttpVersion,
    downstream_upgrade: Option<hyper::upgrade::OnUpgrade>,
    upgrade_context: Option<UpgradeDispatchContext>,
    identity_lifetime: HttpIdentityLifetime,
    validation_ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse {
    let selection = ListenerResponseSelection::new(&forwarding);
    let mut handled = dispatch_forwarding_request_inner(
        forwarding,
        downstream_method,
        downstream_version,
        downstream_upgrade,
        upgrade_context,
        identity_lifetime,
        validation_ticket,
    )
    .await;
    if let Some(selection) = selection {
        selection.retain_local(&mut handled);
        handled.forwarding = Some(selection);
    }
    handled
}

async fn dispatch_forwarding_request_inner(
    forwarding: Box<StandaloneForwarding>,
    downstream_method: HttpMethod,
    downstream_version: HttpVersion,
    downstream_upgrade: Option<hyper::upgrade::OnUpgrade>,
    upgrade_context: Option<UpgradeDispatchContext>,
    identity_lifetime: HttpIdentityLifetime,
    validation_ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse {
    if let Some(downstream_upgrade) = downstream_upgrade {
        let Some(context) = upgrade_context else {
            return failure_with_opaque_body_owner(
                StatusCode::INTERNAL_SERVER_ERROR,
                downstream_version,
                Some(Box::new((downstream_upgrade, forwarding))),
            );
        };
        return dispatch_forwarding_upgrade(
            forwarding,
            downstream_upgrade,
            &downstream_method,
            downstream_version,
            context,
            identity_lifetime,
            validation_ticket,
        )
        .await;
    }
    Box::pin(dispatch_ordinary_forwarding(
        forwarding,
        &downstream_method,
        downstream_version,
        identity_lifetime,
        validation_ticket.as_ref(),
    ))
    .await
}

async fn dispatch_forwarding_upgrade(
    forwarding: Box<StandaloneForwarding>,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    context: UpgradeDispatchContext,
    identity_lifetime: HttpIdentityLifetime,
    validation_ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse {
    let observation = forwarding
        .listener_observation()
        .map(|(observation, _)| observation);
    let Ok(handoff_permit) = context.handoff_tx.clone().try_reserve_owned() else {
        return failure_with_opaque_body_owner(
            StatusCode::SERVICE_UNAVAILABLE,
            downstream_version,
            Some(Box::new((downstream_upgrade, forwarding))),
        );
    };
    let connection_close = Arc::clone(&context.connection_close);
    let forwarding = match forwarding.with_identity_lifetime(identity_lifetime) {
        Ok(forwarding) => forwarding,
        Err(forwarding) => {
            drop(handoff_permit);
            return failure_with_opaque_body_owner(
                StatusCode::INTERNAL_SERVER_ERROR,
                downstream_version,
                Some(Box::new((downstream_upgrade, forwarding))),
            );
        }
    };
    match dispatch_upgrade(
        context.runtime,
        forwarding,
        downstream_upgrade,
        validation_ticket.take(),
    )
    .await
    {
        Ok(HttpUpgradeDispatch::Ordinary {
            response,
            sidecar,
            downstream_owner,
            validation_ticket: returned_ticket,
            response_processing,
        }) => {
            drop(handoff_permit);
            *validation_ticket = returned_ticket;
            handle_upgrade_ordinary_response(
                response,
                sidecar,
                downstream_owner,
                downstream_method,
                downstream_version,
                response_processing,
            )
            .await
        }
        Ok(HttpUpgradeDispatch::Switching {
            response,
            committed,
            publication,
            validation_ticket,
        }) => {
            if validation_ticket
                .is_some_and(|ticket| ticket.resolve(RequestDisposition::SwitchProtocol).is_err())
            {
                if let Some(observation) = observation.as_ref() {
                    observation.reserve_listener_local_delivery();
                    observation
                        .note_listener_failure(crate::ForwardingDeliveryOutcome::DeliveryFailed);
                }
                drop(handoff_permit);
                let downstream_owner = publication.cancel();
                committed.submit_terminal(UpgradeTerminalCause::Cancelled);
                if committed.wait_closed().await.is_err() {
                    connection_close.fail();
                }
                return failure_with_opaque_body_owner(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    downstream_version,
                    Some(downstream_owner),
                );
            }
            handoff_permit.send(ConnectionHandoff::Upgrade(committed));
            let mut response = *response;
            response.body_mut().retain_body_owner(Box::new(publication));
            HandledResponse {
                forwarding: None,
                local_failure: None,
                response,
                close_connection: false,
                disposition: RequestDisposition::SwitchProtocol,
            }
        }
        Err(failure) => {
            let (error, downstream_owner, returned_ticket) = failure.into_parts();
            *validation_ticket = returned_ticket;
            let mut handled =
                upgrade_failure_response(error, downstream_version, &connection_close);
            handled
                .response
                .body_mut()
                .retain_body_owner(downstream_owner);
            handled
        }
    }
}

async fn handle_upgrade_ordinary_response(
    response: crate::ForwardingResponse,
    sidecar: Box<dyn Send>,
    downstream_owner: Box<dyn Send>,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: Option<Box<crate::http_upgrade::PendingResponseProcessing>>,
) -> HandledResponse {
    let actively_processed = processing.is_some();
    match prepare_upgrade_ordinary_response(
        response,
        sidecar,
        downstream_method,
        downstream_version,
        processing,
    )
    .await
    {
        Ok(mut response) => {
            response.body_mut().retain_body_owner(downstream_owner);
            let close_connection = matches!(
                crate::downstream_response::take_synthetic_response_connection(&mut response),
                Some(crate::HttpUnitConnectionDisposition::Close)
            );
            HandledResponse {
                forwarding: None,
                local_failure: None,
                response,
                close_connection,
                disposition: if close_connection {
                    RequestDisposition::Close
                } else {
                    RequestDisposition::ContinueHttp
                },
            }
        }
        Err(error) => failure_with_opaque_body_owner(
            if actively_processed {
                response_processing_failure_status(error)
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            },
            downstream_version,
            Some(downstream_owner),
        ),
    }
}

fn response_processing_failure_status(error: RuntimeError) -> StatusCode {
    match error {
        RuntimeError::BodyStorageCharge(
            crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
        ) => StatusCode::TOO_MANY_REQUESTS,
        RuntimeError::BodyStorageCharge(
            crate::BodyStorageChargeError::GlobalCapacityExceeded
            | crate::BodyStorageChargeError::Unavailable
            | crate::BodyStorageChargeError::RequestCapacityExceeded,
        )
        | RuntimeError::LimitExceeded => StatusCode::SERVICE_UNAVAILABLE,
        RuntimeError::RequestRejected => StatusCode::FORBIDDEN,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn prepare_upgrade_ordinary_response(
    response: crate::ForwardingResponse,
    sidecar: Box<dyn Send>,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: Option<Box<crate::http_upgrade::PendingResponseProcessing>>,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    match processing {
        Some(processing) => {
            crate::downstream_response::processed_forwarded_response(
                response,
                sidecar,
                downstream_method,
                downstream_version,
                processing.processing,
                processing.clock,
                processing.cancellation,
            )
            .await
        }
        None => forwarded_response(response, sidecar, downstream_method, downstream_version).await,
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_ordinary_forwarding(
    mut forwarding: Box<StandaloneForwarding>,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    identity_lifetime: HttpIdentityLifetime,
    validation_ticket: Option<&IngressValidationTicket>,
) -> HandledResponse {
    let input =
        validation_ticket.and_then(|ticket| ticket.watch_forwarding(forwarding.peer_eof.take()));
    let (
        executor,
        exchange,
        target,
        mut resources,
        sidecar,
        upgrade_admission,
        upgrade_capture,
        health_permit,
        request_stream_processing,
        response_processing,
    ) = forwarding.into_parts();
    let watch = input.map(|(watch, failure)| {
        resources.track_downstream_read_failure(failure);
        watch
    });
    let sidecar = crate::OpaqueFinalOwner::new(sidecar);
    if resources
        .link_identity_lifetime(identity_lifetime.clone())
        .is_err()
    {
        return failure_with_opaque_body_owner(
            StatusCode::INTERNAL_SERVER_ERROR,
            downstream_version,
            Some(sidecar.boxed_handle()),
        );
    }
    if downstream_version == HttpVersion::Http2 {
        let Some(cancellation) = H2StreamCancellation::current() else {
            return failure_with_opaque_body_owner(
                StatusCode::INTERNAL_SERVER_ERROR,
                downstream_version,
                Some(sidecar.boxed_handle()),
            );
        };
        resources = resources.with_downstream_abort(cancellation);
    }
    let response_clock = exchange.clock();
    let response_cancellation = resources.cancellation();
    let response = match request_stream_processing {
        Some(crate::StreamRequestAttachment::Active(processing)) => {
            executor
                .execute_with_request_stream_processing(
                    exchange,
                    target,
                    resources,
                    health_permit,
                    processing,
                )
                .await
        }
        Some(crate::StreamRequestAttachment::Observe(observation)) => {
            executor
                .execute_with_request_stream_observation(
                    exchange,
                    target,
                    resources,
                    health_permit,
                    observation,
                )
                .await
        }
        None => match health_permit {
            Some(health_permit) => executor
                .execute_with_health_permit(exchange, target, resources, health_permit)
                .await
                .map(crate::forwarding_executor::ForwardingExecutionOutcome::Response),
            None => executor
                .execute(exchange, target, resources)
                .await
                .map(crate::forwarding_executor::ForwardingExecutionOutcome::Response),
        },
    };
    drop(upgrade_admission);
    drop(upgrade_capture);
    match response {
        Ok(crate::forwarding_executor::ForwardingExecutionOutcome::Synthetic {
            response: synthetic,
            terminal,
            observation,
        }) => {
            drop(watch);
            let terminal = crate::downstream_response::DownstreamForwardingTerminal::new(
                terminal,
                Arc::clone(&response_clock),
                observation,
            );
            let (response, connection) = synthetic.into_parts();
            let close_connection =
                matches!(connection, crate::HttpUnitConnectionDisposition::Close);
            match local_response_with_identity(
                response,
                downstream_method,
                downstream_version,
                identity_lifetime,
                None,
                Some(sidecar.boxed_handle()),
            )
            .await
            {
                Ok(mut response) => {
                    crate::downstream_response::retain_forwarding_terminal(&mut response, terminal);
                    HandledResponse {
                        forwarding: None,
                        local_failure: None,
                        response,
                        close_connection,
                        disposition: if close_connection {
                            RequestDisposition::Close
                        } else {
                            RequestDisposition::ContinueHttp
                        },
                    }
                }
                Err(IdentityLocalResponseFailure::Cancelled(owner)) => {
                    terminal.cancelled();
                    failure_with_opaque_body_owner(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        downstream_version,
                        owner.or_else(|| Some(sidecar.boxed_handle())),
                    )
                }
                Err(IdentityLocalResponseFailure::Conversion(owner)) => {
                    terminal.failed();
                    failure_with_opaque_body_owner(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        downstream_version,
                        owner.or_else(|| Some(sidecar.boxed_handle())),
                    )
                }
            }
        }
        Ok(crate::forwarding_executor::ForwardingExecutionOutcome::Response(response)) => {
            let actively_processed = response_processing.is_some();
            let prepared = match response_processing {
                Some(processing) => {
                    crate::downstream_response::processed_forwarded_response(
                        response,
                        sidecar.boxed_handle(),
                        downstream_method,
                        downstream_version,
                        processing,
                        Arc::clone(&response_clock),
                        response_cancellation,
                    )
                    .await
                }
                None => {
                    forwarded_response(
                        response,
                        sidecar.boxed_handle(),
                        downstream_method,
                        downstream_version,
                    )
                    .await
                }
            };
            match prepared {
                Ok(mut response) => {
                    let synthetic = crate::downstream_response::take_synthetic_response_connection(
                        &mut response,
                    );
                    // Only a forwarded body prolongs observation. A local failure
                    // or processor-generated reply can still have bytes to send.
                    if synthetic.is_none()
                        && let Some(watch) = watch
                        && !hyper::body::Body::is_end_stream(response.body())
                        && watch.response_body()
                    {
                        response.body_mut().retain_owner(Box::new(watch));
                    }
                    let close_connection =
                        matches!(synthetic, Some(crate::HttpUnitConnectionDisposition::Close));
                    HandledResponse {
                        forwarding: None,
                        local_failure: None,
                        response,
                        close_connection,
                        disposition: if close_connection {
                            RequestDisposition::Close
                        } else {
                            RequestDisposition::ContinueHttp
                        },
                    }
                }
                Err(error) if actively_processed => failure_with_opaque_body_owner(
                    response_processing_failure_status(error),
                    downstream_version,
                    Some(sidecar.boxed_handle()),
                ),
                Err(_) => failure_with_opaque_body_owner(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    downstream_version,
                    Some(sidecar.boxed_handle()),
                ),
            }
        }
        Err(error) => {
            let mut handled = HandledResponse::forwarding_failure(error, downstream_version);
            handled
                .response
                .body_mut()
                .retain_body_owner(sidecar.boxed_handle());
            handled
        }
    }
}

fn failure_with_body_owner(
    status: StatusCode,
    version: HttpVersion,
    owner: Option<hyper::upgrade::OnUpgrade>,
) -> HandledResponse {
    failure_with_opaque_body_owner(
        status,
        version,
        owner.map(|owner| Box::new(owner) as Box<dyn Send>),
    )
}

fn failure_with_opaque_body_owner(
    status: StatusCode,
    version: HttpVersion,
    owner: Option<Box<dyn Send>>,
) -> HandledResponse {
    let mut handled = HandledResponse::failure(status, version);
    if let Some(owner) = owner {
        handled.response.body_mut().retain_body_owner(owner);
    }
    handled
}

fn replace_with_failure_retaining_body(
    mut handled: HandledResponse,
    status: StatusCode,
    version: HttpVersion,
) -> HandledResponse {
    let mut replacement = HandledResponse::failure(status, version);
    if let Some(selection) = handled.forwarding.take() {
        // Reserve the new body before releasing any old terminal owner.
        selection.retain_local(&mut replacement);
        replacement.forwarding = Some(selection);
    }
    let previous_body = handled.response.into_body();
    replacement
        .response
        .body_mut()
        .retain_body_owner(Box::new(previous_body));
    replacement
}

fn upgrade_failure_response(
    error: HttpUpgradeError,
    downstream_version: HttpVersion,
    connection_close: &ConnectionClose,
) -> HandledResponse {
    match error {
        HttpUpgradeError::Forwarding(error) => {
            HandledResponse::forwarding_failure(error, downstream_version)
        }
        HttpUpgradeError::Admission => {
            HandledResponse::failure(StatusCode::SERVICE_UNAVAILABLE, downstream_version)
        }
        HttpUpgradeError::ResourceDenied(denial) => {
            if denial.scope() == crate::UpgradeResourceScope::QuotaSubject {
                let mut response =
                    HandledResponse::failure(StatusCode::TOO_MANY_REQUESTS, downstream_version);
                response
                    .response
                    .headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from_static("1"));
                response
            } else {
                HandledResponse::failure(StatusCode::SERVICE_UNAVAILABLE, downstream_version)
            }
        }
        HttpUpgradeError::Internal => {
            connection_close.fail();
            HandledResponse::failure(StatusCode::INTERNAL_SERVER_ERROR, downstream_version)
        }
        HttpUpgradeError::Invalid => {
            HandledResponse::failure(StatusCode::INTERNAL_SERVER_ERROR, downstream_version)
        }
    }
}

pub(crate) fn observed_request_disposition<B>(
    request: &Request<B>,
) -> Option<crate::http1::IngressRequestKind> {
    if request.version() == Version::HTTP_2 {
        return None;
    }
    if request.method() == http::Method::CONNECT {
        return Some(crate::http1::IngressRequestKind::Connect);
    }
    let connection_upgrade = request.headers().get_all(CONNECTION).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b',')
            .any(|token| trim_http_ows(token).eq_ignore_ascii_case(b"upgrade"))
    });
    Some(
        if connection_upgrade && request.headers().contains_key(UPGRADE) {
            crate::http1::IngressRequestKind::Upgrade
        } else {
            crate::http1::IngressRequestKind::Ordinary
        },
    )
}

fn trim_http_ows(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn neutral_version(version: Version) -> Result<HttpVersion, RuntimeError> {
    match version {
        Version::HTTP_10 => Ok(HttpVersion::Http10),
        Version::HTTP_11 => Ok(HttpVersion::Http11),
        Version::HTTP_2 => Ok(HttpVersion::Http2),
        _ => Err(RuntimeError::InvalidInput),
    }
}

#[cfg(test)]
#[allow(clippy::large_futures)]
mod tests {
    #[cfg(unix)]
    mod local_service;
    #[cfg(unix)]
    mod observation;

    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::net::Ipv4Addr;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;
    use std::time::Duration;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};

    use access_flow::{
        AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput,
        AccessFlowAdmissionOutcome, AccessFlowAllowedPresentations, AccessFlowDestination,
        AccessFlowPreface, EstablishedAccessFlowChannel,
    };
    #[cfg(unix)]
    use http_access_mitm::{
        GeneratedCertificateAuthority, MitmLimits, PrivateStorageRoot, StaticTlsIdentity,
        StaticTlsIdentityId, TrustedIdentityFiles,
    };
    use http_access_types::{
        AllowedForwardingRoutes, BodyLimits, BodyRepresentation, DecisionProvenance,
        DecisionReason, DecisionReasonCategory, EffectivePolicy, ForwardingPlan,
        ForwardingPlanInput, HttpProtocolSet, InterceptedRequestFacts, PlanBinding,
        PolicyGeneration, PolicyHeaderFacts, RedirectPolicy, RequestBodyPolicy, ResponsePolicy,
        Route, SnapshotIdentity, StageTimeouts, TlsTrust, TrailerPolicy, TransportSecurity,
        UpgradePolicy,
    };
    use http_body::Body as _;
    use http_body_util::BodyExt as _;
    use hyper_util::rt::TokioExecutor;
    #[cfg(unix)]
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    #[cfg(unix)]
    use rustls::crypto::{
        WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
    };
    #[cfg(unix)]
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    #[cfg(unix)]
    use rustls::{
        ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
    };
    #[cfg(unix)]
    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
    #[cfg(unix)]
    use tokio::net::{TcpListener, TcpStream};
    #[cfg(unix)]
    use tokio_rustls::{TlsConnector, client::TlsStream};

    use super::*;
    use crate::test_body::TestBody;
    use crate::upgrade_runtime::{
        UpgradeAdmissionPlan, UpgradeEntryPlan, UpgradeRelayPair, UpgradeTerminalControl,
    };
    use crate::{
        BodyBounds, BoxFuture, Clock, DecisionProvider, ForwardingAdmission, ForwardingExecutor,
        ForwardingNetworkFacts, ForwardingNetworkGuard, ForwardingResources, ForwardingRetention,
        ForwardingTerminal, ForwardingTerminalOutcome, ForwardingTerminalOwner,
        HttpUnitConnectionDisposition, HttpUnitSyntheticResponse, PreparedStandaloneRequest,
        ProviderOutcome, RequestPipelineError, RuntimeBody, RuntimeRequest, RuntimeResourceLimits,
        RuntimeResponse, SnapshotLease, SnapshotLeaseInput, SnapshotRegistries, StandaloneDispatch,
        StandaloneExchange, StandaloneForwarding, StandaloneTrusted, UpgradeRuntimeLimits,
    };

    fn synthetic_terminal(response: HttpUnitSyntheticResponse) -> StandaloneTerminal {
        let (response, connection) = response.into_parts();
        StandaloneTerminal::Local {
            response: Box::new(response),
            close_connection: matches!(connection, HttpUnitConnectionDisposition::Close),
        }
    }

    #[cfg(unix)]
    static NEXT_TLS_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

    #[cfg(unix)]
    const STATIC_CERTIFICATE_DER_BASE64: &str = "MIIBvTCCAWOgAwIBAgIUfZzK+c/bkzpOFY15IZR1upc+cGIwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXZWMtZml4dHVyZS5leGFtcGxlLnRlc3QwHhcNMjYwNzE3MjEyOTAxWhcNMzYwNzE0MjEyOTAxWjAiMSAwHgYDVQQDDBdlYy1maXh0dXJlLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKjGfMXHtW2CxXWqtm8tqH2ey3oRlHZ8hPFIOXQg7sYRg3C0tHvxcjW9Sc5+UVMSyJz8ikMzBHfXchhDkGqEKh2jdzB1MB0GA1UdDgQWBBSH7pvX6ymCKRNKyJxTrQsyq9u0/jAfBgNVHSMEGDAWgBSH7pvX6ymCKRNKyJxTrQsyq9u0/jAPBgNVHRMBAf8EBTADAQH/MCIGA1UdEQQbMBmCF2VjLWZpeHR1cmUuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQCai0tzOZvXio4y7cVNlTbFNRT1/7SIy2zc9I2G6jXNuQIgKSgeYQ1ZDjcH2gEvyaTbi/jBdgi15kW1sDL9abXUcaE=";
    #[cfg(unix)]
    const STATIC_PRIVATE_KEY_DER_BASE64: &str = "MHcCAQEEIIIAMY3o82/f3sE2rGzvoVlyZF2FHEX4JasBcJaGuaN6oAoGCCqGSM49AwEHoUQDQgAEqMZ8xce1bYLFdaq2by2ofZ7LehGUdnyE8Ug5dCDuxhGDcLS0e/FyNb1Jzn5RUxLInPyKQzMEd9dyGEOQaoQqHQ==";

    struct DisabledHttpIdentityAdmission;

    static DISABLED_HTTP_BEARER_ADMISSION: DisabledHttpIdentityAdmission =
        DisabledHttpIdentityAdmission;

    fn local_projection() -> StandaloneIngressProjection {
        StandaloneIngressProjection::from_tcp("127.0.0.1:41000".parse().unwrap(), true)
    }

    struct ReloadableCapacityHttpIdentityAdmission {
        capacity: AtomicUsize,
        samples: AtomicUsize,
    }

    impl ReloadableCapacityHttpIdentityAdmission {
        fn new(capacity: usize) -> Self {
            Self {
                capacity: AtomicUsize::new(capacity),
                samples: AtomicUsize::new(0),
            }
        }
    }

    impl HttpIdentityAdmission for ReloadableCapacityHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            self.samples.fetch_add(1, Ordering::SeqCst);
            crate::HttpConnectionAuthenticationCapacity::new(self.capacity.load(Ordering::SeqCst))
                .unwrap()
        }

        fn admit<'a>(
            &'a self,
            _input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            unreachable!("connection capacity tests do not perform bearer admission")
        }
    }

    impl HttpIdentityAdmission for DisabledHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn admit<'a>(
            &'a self,
            _input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                Box::pin(std::future::ready(Err(
                    HttpIdentityAdmissionError::Unavailable,
                )))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    fn disabled_http_bearer_admission() -> Arc<dyn HttpIdentityAdmission> {
        Arc::new(DisabledHttpIdentityAdmission)
    }

    fn identity_listener_config(
        mode: ListenerMode,
        identity: ListenerIdentityContract,
    ) -> ListenerConfig {
        let protocols =
            HttpProtocolSet::new(vec![HttpProtocol::Http1, HttpProtocol::Http2]).unwrap();
        let limits = crate::ListenerLimits::new(1, 8, Duration::from_secs(1)).unwrap();
        match mode {
            ListenerMode::ExplicitHttp => {
                ListenerConfig::explicit_http(protocols, Http1ConnectPolicy::Deny, identity, limits)
            }
            ListenerMode::TransparentHttp => {
                ListenerConfig::transparent_http(protocols, identity, limits)
            }
            ListenerMode::ExplicitHttps => ListenerConfig::explicit_https(
                protocols,
                Http1ConnectPolicy::Deny,
                identity,
                Duration::from_secs(1),
                limits,
            ),
            ListenerMode::TransparentHttps => ListenerConfig::transparent_https(
                protocols,
                identity,
                Duration::from_secs(1),
                limits,
            ),
            ListenerMode::OriginHttp => {
                ListenerConfig::origin_http(protocols, identity, None, limits)
            }
            ListenerMode::OriginHttps => ListenerConfig::origin_https(
                protocols,
                identity,
                None,
                Duration::from_secs(1),
                limits,
            ),
        }
        .unwrap()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn access_flow_connection_activation_rejection_preserves_tls_semantics() {
        let cases = [
            (
                MitmTlsError::InvalidIdentity,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
            (
                MitmTlsError::InvalidServerName,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::InvalidServerName,
            ),
            (
                MitmTlsError::MissingServerName,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::MissingServerName,
            ),
            (
                MitmTlsError::ServerNameMismatch,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::InvalidServerName,
            ),
            (
                MitmTlsError::ApplicationProtocol,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::ApplicationProtocol,
            ),
            (
                MitmTlsError::DeadlineExceeded,
                RuntimeError::DeadlineExceeded,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                HttpAccessConnectionRejectionReason::DeadlineExceeded,
            ),
            (
                MitmTlsError::ShuttingDown,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
            (
                MitmTlsError::Transport,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                HttpAccessConnectionRejectionReason::Transport,
            ),
            (
                MitmTlsError::Handshake,
                RuntimeError::RequestRejected,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                HttpAccessConnectionRejectionReason::Handshake,
            ),
        ];

        for (error, expected_runtime, expected_phase, expected_reason) in cases {
            assert_eq!(tls_rejection(error), (expected_phase, expected_reason));
            assert_eq!(tls_rejection_reason(error), expected_reason);
            assert_eq!(tls_rejection_runtime(error), expected_runtime);

            let ConnectionHandlerError::Rejected(rejection) = connection_activation_rejection(
                ListenerTransport::AccessFlow,
                ConnectionActivationError::Tls(error),
            ) else {
                panic!("TLS activation rejection was not connection-local");
            };
            assert_eq!(rejection.runtime, expected_runtime);
            assert_eq!(
                rejection.access_flow,
                Some(crate::listener::UnstampedAccessFlowConnectionRejection {
                    phase: expected_phase,
                    reason: expected_reason,
                    server_name: None,
                })
            );

            let ConnectionHandlerError::Rejected(tcp_rejection) = connection_activation_rejection(
                ListenerTransport::Tcp,
                ConnectionActivationError::Tls(error),
            ) else {
                panic!("TCP TLS activation rejection was not connection-local");
            };
            assert_eq!(tcp_rejection.runtime, expected_runtime);
            assert!(tcp_rejection.access_flow.is_none());
        }

        let exhaustive_semantics = [
            (
                TlsRejectionKind::InvalidIdentity,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
            (
                TlsRejectionKind::InvalidServerName,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::InvalidServerName,
            ),
            (
                TlsRejectionKind::MissingServerName,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::MissingServerName,
            ),
            (
                TlsRejectionKind::ServerNameMismatch,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::InvalidServerName,
            ),
            (
                TlsRejectionKind::ApplicationProtocol,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                HttpAccessConnectionRejectionReason::ApplicationProtocol,
            ),
            (
                TlsRejectionKind::DeadlineExceeded,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                HttpAccessConnectionRejectionReason::DeadlineExceeded,
            ),
            (
                TlsRejectionKind::ShuttingDown,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
            (
                TlsRejectionKind::CapacityExceeded,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                HttpAccessConnectionRejectionReason::CapacityExceeded,
            ),
            (
                TlsRejectionKind::Transport,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                HttpAccessConnectionRejectionReason::Transport,
            ),
            (
                TlsRejectionKind::Handshake,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                HttpAccessConnectionRejectionReason::Handshake,
            ),
            (
                TlsRejectionKind::Unknown,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
        ];
        for (kind, expected_phase, expected_reason) in exhaustive_semantics {
            assert_eq!(tls_rejection_phase_kind(kind), expected_phase);
            assert_eq!(tls_rejection_reason_kind(kind), expected_reason);
        }

        for (error, expected_runtime, expected_reason) in [
            (
                ConnectionActivationError::DeadlineExceeded,
                RuntimeError::DeadlineExceeded,
                HttpAccessConnectionRejectionReason::DeadlineExceeded,
            ),
            (
                ConnectionActivationError::Transport,
                RuntimeError::ServiceFailure,
                HttpAccessConnectionRejectionReason::Transport,
            ),
        ] {
            let ConnectionHandlerError::Rejected(rejection) =
                connection_activation_rejection(ListenerTransport::AccessFlow, error)
            else {
                panic!("protocol activation rejection was not connection-local");
            };
            assert_eq!(rejection.runtime, expected_runtime);
            let diagnostic = rejection.access_flow.unwrap();
            assert_eq!(
                diagnostic.phase,
                HttpAccessConnectionRejectionPhase::ProtocolSelection
            );
            assert_eq!(diagnostic.reason, expected_reason);
            assert!(diagnostic.server_name.is_none());
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn transparent_sni_rejection_preserves_phase_reason_name_and_deadline_category() {
        let phases = [
            (
                MitmTlsSniFailurePhase::ClientHello,
                HttpAccessConnectionRejectionPhase::TlsClientHello,
            ),
            (
                MitmTlsSniFailurePhase::Identity,
                HttpAccessConnectionRejectionPhase::TlsIdentity,
            ),
            (
                MitmTlsSniFailurePhase::Handshake,
                HttpAccessConnectionRejectionPhase::TlsHandshake,
            ),
        ];
        let reasons = [
            (
                MitmTlsError::InvalidIdentity,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
            (
                MitmTlsError::InvalidServerName,
                HttpAccessConnectionRejectionReason::InvalidServerName,
            ),
            (
                MitmTlsError::MissingServerName,
                HttpAccessConnectionRejectionReason::MissingServerName,
            ),
            (
                MitmTlsError::ServerNameMismatch,
                HttpAccessConnectionRejectionReason::InvalidServerName,
            ),
            (
                MitmTlsError::ApplicationProtocol,
                HttpAccessConnectionRejectionReason::ApplicationProtocol,
            ),
            (
                MitmTlsError::DeadlineExceeded,
                HttpAccessConnectionRejectionReason::DeadlineExceeded,
            ),
            (
                MitmTlsError::ShuttingDown,
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
            ),
            (
                MitmTlsError::Transport,
                HttpAccessConnectionRejectionReason::Transport,
            ),
            (
                MitmTlsError::Handshake,
                HttpAccessConnectionRejectionReason::Handshake,
            ),
        ];
        let server_name = CanonicalHost::new("diagnostic.example.test").unwrap();

        for (source_phase, expected_phase) in phases {
            for (error, expected_reason) in reasons {
                let (phase, reason, retained_name) =
                    tls_sni_rejection(source_phase, error, Some(server_name.clone()));
                assert_eq!(phase, expected_phase);
                assert_eq!(reason, expected_reason);
                assert_eq!(retained_name.as_ref(), Some(&server_name));
                let expected_runtime = if error == MitmTlsError::DeadlineExceeded {
                    RuntimeError::DeadlineExceeded
                } else {
                    RuntimeError::RequestRejected
                };
                assert_eq!(tls_rejection_runtime(error), expected_runtime);

                let ConnectionHandlerError::Rejected(rejection) = connection_activation_rejection(
                    ListenerTransport::AccessFlow,
                    ConnectionActivationError::TlsSni {
                        phase: source_phase,
                        error,
                        server_name: Some(server_name.clone()),
                    },
                ) else {
                    panic!("SNI TLS activation rejection was not connection-local");
                };
                assert_eq!(rejection.runtime, expected_runtime);
                assert_eq!(
                    rejection.access_flow,
                    Some(crate::listener::UnstampedAccessFlowConnectionRejection {
                        phase: expected_phase,
                        reason: expected_reason,
                        server_name: Some(server_name.clone()),
                    })
                );
            }
        }

        let (_, _, absent_name) = tls_sni_rejection(
            MitmTlsSniFailurePhase::ClientHello,
            MitmTlsError::MissingServerName,
            None,
        );
        assert!(absent_name.is_none());

        let ConnectionHandlerError::Rejected(missing_name) = connection_activation_rejection(
            ListenerTransport::AccessFlow,
            ConnectionActivationError::TlsSni {
                phase: MitmTlsSniFailurePhase::ClientHello,
                error: MitmTlsError::MissingServerName,
                server_name: None,
            },
        ) else {
            panic!("missing-SNI activation rejection was not connection-local");
        };
        assert!(missing_name.access_flow.unwrap().server_name.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transparent_https_access_flow_reports_real_missing_sni_rejection() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, _) = generated_acceptor(&directory);
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(2)))
                .unwrap();
        let service = crate::HttpAccessFlowService::new(
            crate::ListenerTlsAcceptors::new(None, None, None, Some(acceptor)),
            disabled_http_bearer_admission(),
            upgrade_forward_factory(),
            Arc::clone(&upgrade_runtime),
        );
        let (mut client, server) = tokio::io::duplex(8_192);
        let destination = AccessFlowDestination::new(Ipv4Addr::LOCALHOST, 443).unwrap();
        AccessFlowPreface::new(
            destination,
            access_identity::IdentityPresentation::Bearer(
                SensitiveBearer::new(TEST_IDENTITY_BEARER).unwrap(),
            ),
            None,
        )
        .write_to(&mut client)
        .await
        .unwrap();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            access_flow::AccessFlowPortPolicy::only([std::num::NonZeroU16::new(443).unwrap()])
                .unwrap(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                access_flow::AccessFlowIngressOrigin::LocalWorkstation,
            ),
            Instant::now() + Duration::from_secs(1),
            &ForwardingCancellation::new(),
            &LifetimeAccessFlowAdmission {
                identity: authenticated_test_identity().await,
                lifetime: ForwardingCancellation::new(),
            },
        )
        .await
        .unwrap();

        let mut client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        client_config.enable_sni = false;
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_config));
        let client_task = tokio::spawn(async move {
            connector
                .connect(
                    ServerName::try_from("missing-sni.example.test").unwrap(),
                    client,
                )
                .await
        });

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            service.serve_access_flow(
                accepted,
                None,
                ListenerConfig::transparent_https(
                    HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                    ListenerIdentityContract::required_x_aw_identity_token(),
                    Duration::from_secs(1),
                    crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
                )
                .unwrap(),
                &ForwardingCancellation::new(),
            ),
        )
        .await
        .expect("transparent HTTPS Access Flow rejection remained active");
        let Err(crate::HttpAccessConnectionError::ConnectionRejected(diagnostic)) = result else {
            panic!("unexpected transparent HTTPS Access Flow result: {result:?}");
        };
        assert_eq!(
            diagnostic.phase(),
            HttpAccessConnectionRejectionPhase::TlsClientHello
        );
        assert_eq!(
            diagnostic.reason(),
            HttpAccessConnectionRejectionReason::MissingServerName
        );
        assert!(diagnostic.server_name().is_none());
        assert!(diagnostic.elapsed() < Duration::from_secs(2));
        assert!(client_task.await.unwrap().is_err());

        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[test]
    fn explicit_connections_sample_current_capacity_once_and_remain_stable() {
        let admission = ReloadableCapacityHttpIdentityAdmission::new(2);
        let config = identity_listener_config(
            ListenerMode::ExplicitHttp,
            ListenerIdentityContract::required_x_aw_identity_token(),
        );
        let https_config = identity_listener_config(
            ListenerMode::ExplicitHttps,
            ListenerIdentityContract::required_x_aw_identity_token(),
        );

        let first = connection_authentication_permits(
            &config,
            ListenerTransport::Tcp,
            &BoundIdentity::disabled(),
            &admission,
        )
        .unwrap();
        assert_eq!(first.permits.available_permits(), 2);
        assert_eq!(admission.samples.load(Ordering::SeqCst), 1);

        admission.capacity.store(5, Ordering::SeqCst);
        let second = connection_authentication_permits(
            &https_config,
            ListenerTransport::Tcp,
            &BoundIdentity::disabled(),
            &admission,
        )
        .unwrap();
        assert_eq!(second.permits.available_permits(), 5);
        assert_eq!(first.permits.available_permits(), 2);
        assert_eq!(admission.samples.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn connection_capacity_is_not_sampled_outside_explicit_unbound_tcp_identity() {
        let admission = ReloadableCapacityHttpIdentityAdmission::new(2);
        let explicit_disabled = identity_listener_config(
            ListenerMode::ExplicitHttp,
            ListenerIdentityContract::disabled(),
        );
        let transparent = identity_listener_config(
            ListenerMode::TransparentHttp,
            ListenerIdentityContract::required_x_aw_identity_token(),
        );
        let explicit_https = identity_listener_config(
            ListenerMode::ExplicitHttps,
            ListenerIdentityContract::required_x_aw_identity_token(),
        );

        for (config, transport, identity) in [
            (
                &explicit_disabled,
                ListenerTransport::Tcp,
                BoundIdentity::disabled(),
            ),
            (
                &transparent,
                ListenerTransport::Tcp,
                BoundIdentity::disabled(),
            ),
            (
                &explicit_https,
                ListenerTransport::AccessFlow,
                BoundIdentity::disabled(),
            ),
            (
                &explicit_https,
                ListenerTransport::Tcp,
                BoundIdentity::anonymous(),
            ),
        ] {
            assert!(
                connection_authentication_permits(config, transport, &identity, &admission)
                    .is_none()
            );
        }
        assert_eq!(admission.samples.load(Ordering::SeqCst), 0);
    }

    fn disabled_request_cancellation() -> HttpRequestCancellation {
        let (_shutdown, receiver) = tokio::sync::watch::channel(false);
        HttpRequestCancellation::new(ConnectionShutdown::test(receiver))
    }

    fn live_request_cancellation() -> (tokio::sync::watch::Sender<bool>, HttpRequestCancellation) {
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        (
            shutdown,
            HttpRequestCancellation::new(ConnectionShutdown::test(receiver)),
        )
    }

    fn assertion_header_policy() -> crate::HttpIngressHeaderPolicy {
        let names = |values: &[&str]| {
            values
                .iter()
                .map(|value| http_access_types::HeaderName::new(*value).unwrap())
                .collect()
        };
        crate::HttpIngressHeaderPolicy::new(
            names(&["x-private-subject"]),
            names(&["x-private-caller", "x-private-context"]),
            names(&[
                "authorization",
                "x-private-subject",
                "x-private-caller",
                "x-private-context",
            ]),
        )
        .unwrap()
    }

    #[test]
    fn subject_headers_are_exact_single_private_inputs() {
        let contract = ListenerIdentityContract::required_authorization_bearer()
            .with_subject_header("x-private-subject")
            .unwrap();
        for invalid in [
            None,
            Some(""),
            Some(" alice"),
            Some("alice "),
            Some("alice,bob"),
            Some("alice%40org"),
            Some("a/b"),
        ] {
            let mut request = Request::builder().body(()).unwrap();
            if let Some(value) = invalid {
                request
                    .headers_mut()
                    .insert("x-private-subject", HeaderValue::from_str(value).unwrap());
            }
            assert_eq!(
                consume_subject(&mut request, contract),
                Err(HttpIdentityFailure::InvalidSubject)
            );
        }
        let mut request = Request::builder()
            .header("x-private-subject", "Alice+org@example")
            .body(())
            .unwrap();
        assert_eq!(
            consume_subject(&mut request, contract)
                .unwrap()
                .unwrap()
                .expose(str::to_owned),
            "Alice+org@example"
        );
        assert!(!request.headers().contains_key("x-private-subject"));
        let mut request = Request::builder()
            .header("x-private-subject", "alice")
            .header("x-private-subject", "bob")
            .body(())
            .unwrap();
        assert_eq!(
            consume_subject(&mut request, contract),
            Err(HttpIdentityFailure::InvalidSubject)
        );
    }

    #[test]
    fn private_hygiene_precedes_stripping_and_preserves_ordinary_authorization() {
        let ordinary = ListenerIdentityContract::disabled();
        let asserted = ListenerIdentityContract::required_authorization_bearer()
            .with_subject_header("x-private-subject")
            .unwrap();
        let policy = assertion_header_policy();
        let mut request = Request::builder()
            .header("authorization", "application credential")
            .header("x-private-caller", "secret")
            .body(())
            .unwrap();
        check_ingress_header_policy(&mut request, ordinary, &policy).unwrap();
        assert_eq!(request.headers()["authorization"], "application credential");
        assert!(!request.headers().contains_key("x-private-caller"));
        for (name, value) in [
            ("x-private-subject", "alice"),
            ("connection", "x-private-caller"),
            ("trailer", "x-private-subject"),
        ] {
            let mut request = Request::builder().header(name, value).body(()).unwrap();
            assert_eq!(
                check_ingress_header_policy(&mut request, ordinary, &policy),
                Err(HttpIdentityFailure::InvalidSubject)
            );
        }
        for name in [
            "x-private-caller",
            "x-private-context",
            "x-aw-identity-token",
            "proxy-authorization",
        ] {
            let mut request = Request::builder().header(name, "private").body(()).unwrap();
            assert_eq!(
                check_ingress_header_policy(&mut request, asserted, &policy),
                Err(HttpIdentityFailure::InvalidSubject)
            );
        }
    }

    #[test]
    fn identity_publication_race_is_service_unavailable_and_noncacheable() {
        let response =
            factory_failure(RuntimeError::IdentityUnavailable, HttpVersion::Http11, None);
        assert_eq!(response.response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(
            preparation_failure_status(RuntimeError::ServiceFailure),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn response_private_header_policy_preserves_benign_metadata_and_challenges() {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let mut response = Response::builder()
                .version(version)
                .status(StatusCode::UNAUTHORIZED)
                .header("x-private-subject", "private-name")
                .header("x-private-caller", "private-secret")
                .header("authorization", "private-secret")
                .header("x-fixture-response", "public")
                .header(WWW_AUTHENTICATE, "Bearer")
                .body(())
                .unwrap();
            apply_response_header_policy(&mut response, &assertion_header_policy());
            for name in ["x-private-subject", "x-private-caller", "authorization"] {
                assert!(!response.headers().contains_key(name));
            }
            assert_eq!(response.headers()["x-fixture-response"], "public");
            assert_eq!(response.headers()[WWW_AUTHENTICATE], "Bearer");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    const TEST_IDENTITY_BEARER: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEF";

    fn local_marker_policy() -> crate::HttpIngressHeaderPolicy {
        crate::HttpIngressHeaderPolicy::new(
            vec![],
            vec![],
            vec![http_access_types::HeaderName::new("x-product-rejection").unwrap()],
        )
        .unwrap()
    }

    fn local_marker_response(trusted: bool, body_size: usize) -> RuntimeResponse {
        let field = |name: &str, value: &str| {
            http_access_types::HeaderField::new(
                http_access_types::HeaderName::new(name).unwrap(),
                http_access_types::HeaderValue::new(value.as_bytes().to_vec()).unwrap(),
            )
        };
        let response = RuntimeResponse::new(
            403,
            vec![
                field("x-product-rejection", "forged-first"),
                field("x-product-rejection", "forged-second"),
                field("x-safe", "public"),
            ],
            RuntimeBody::from_chunks(
                vec![vec![b'x'; body_size]],
                bounds(),
                Arc::new(TestClock),
                crate::test_body_budget(4_096).unwrap(),
                101,
            )
            .unwrap(),
            crate::LocalResponsePolicy {
                body_bounds: bounds(),
                max_header_count: 8,
                max_header_bytes: 1_024,
                request_brand: Arc::new(()),
            },
        )
        .unwrap();
        if trusted {
            response
                .with_trusted_local_headers(vec![
                    field("x-product-rejection", "content_rejected"),
                    field("x-unregistered", "never-publish"),
                ])
                .unwrap()
        } else {
            response
        }
    }

    #[tokio::test]
    async fn trusted_local_headers_survive_h1_h2_and_head_without_synthetic_forgery() {
        for version in [HttpVersion::Http11, HttpVersion::Http2] {
            for method in ["GET", "HEAD"] {
                for trusted in [false, true] {
                    // Ordinary provider/processor synthesis carries only ordinary
                    // headers and cannot manufacture the private provenance.
                    let synthetic = HttpUnitSyntheticResponse::new(
                        local_marker_response(trusted, 6),
                        HttpUnitConnectionDisposition::KeepAlive,
                    );
                    let (response, _) = synthetic.into_parts();
                    let mut response =
                        local_response(response, &HttpMethod::new(method).unwrap(), version)
                            .await
                            .unwrap();
                    apply_response_header_policy(&mut response, &local_marker_policy());
                    assert_eq!(response.headers()["x-safe"], "public");
                    assert!(!response.headers().contains_key("x-unregistered"));
                    assert_eq!(
                        response
                            .headers()
                            .get_all("x-product-rejection")
                            .iter()
                            .count(),
                        usize::from(trusted)
                    );
                    if trusted {
                        assert_eq!(
                            response.headers()["x-product-rejection"],
                            "content_rejected"
                        );
                    }
                    assert!(
                        response
                            .extensions()
                            .get::<crate::TrustedLocalHeaders>()
                            .is_none()
                    );
                    let bytes = response.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(bytes.len(), if method == "HEAD" { 0 } else { 6 });
                }
            }
        }
    }

    #[tokio::test]
    async fn failed_local_conversion_and_response_replacement_discard_trusted_headers() {
        for version in [HttpVersion::Http11, HttpVersion::Http2] {
            let retirement = ForwardingCancellation::new();
            let lifetime =
                HttpIdentityLifetime::from_retirement_for_test(Arc::new(retirement.clone()));
            retirement.cancel();
            let cancelled = local_response_with_identity(
                local_marker_response(true, 6),
                &HttpMethod::new("GET").unwrap(),
                version,
                lifetime,
                None,
                None,
            )
            .await;
            assert!(matches!(
                cancelled,
                Err(IdentityLocalResponseFailure::Cancelled(_))
            ));
            let result = local_response_with_identity(
                local_marker_response(true, 1_025),
                &HttpMethod::new("HEAD").unwrap(),
                version,
                HttpIdentityLifetime::unbounded(),
                None,
                None,
            )
            .await;
            assert!(matches!(
                result,
                Err(IdentityLocalResponseFailure::Conversion(_))
            ));
            let response = local_response(
                local_marker_response(true, 6),
                &HttpMethod::new("GET").unwrap(),
                version,
            )
            .await
            .unwrap();
            let handled = HandledResponse {
                response,
                forwarding: None,
                local_failure: None,
                close_connection: false,
                disposition: RequestDisposition::ContinueHttp,
            };
            let mut replacement = replace_with_failure_retaining_body(
                handled,
                StatusCode::INTERNAL_SERVER_ERROR,
                version,
            );
            apply_response_header_policy(&mut replacement.response, &local_marker_policy());
            assert!(
                !replacement
                    .response
                    .headers()
                    .contains_key("x-product-rejection")
            );
            assert!(
                replacement
                    .response
                    .extensions()
                    .get::<crate::TrustedLocalHeaders>()
                    .is_none()
            );
        }
    }

    #[test]
    fn ordinary_response_heads_cannot_forge_product_local_headers() {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for status in [101, 200, 403, 500] {
                let mut response = Response::builder()
                    .version(version)
                    .status(status)
                    .header("X-Product-Rejection", "content_rejected")
                    .header("x-product-rejection", "another")
                    .header("x-safe", "public")
                    .body(())
                    .unwrap();
                apply_response_header_policy(&mut response, &local_marker_policy());
                assert!(!response.headers().contains_key("x-product-rejection"));
                assert_eq!(response.headers()["x-safe"], "public");
            }
        }
    }
    #[cfg(unix)]
    const ORIGIN_IDENTITY_BEARER_A: &[u8] = b"origin-identity-aaaaaaaaaaaaaaaa";
    #[cfg(unix)]
    const ORIGIN_IDENTITY_BEARER_B: &[u8] = b"origin-identity-bbbbbbbbbbbbbbbb";

    struct RecordingHttpIdentityAdmission {
        calls: Arc<AtomicUsize>,
        result: Result<AuthenticatedIdentity, HttpIdentityAdmissionError>,
    }

    /// Product-owned facts that only the admitting product understands.
    struct DynamicProductFacts(&'static str);

    fn dynamic_attachment_marker(identity: &IdentityContext) -> Option<&'static str> {
        identity
            .authenticated()?
            .attachment()?
            .downcast_ref::<DynamicProductFacts>()
            .map(|facts| facts.0)
    }

    fn dynamic_test_identity(
        principal: &str,
        stamp: u8,
        marker: &'static str,
    ) -> AuthenticatedIdentity {
        let authority = access_identity::AuthorityId::new("aw").unwrap();
        let limits =
            access_identity::DynamicIdentityLimits::new(authority.clone(), 64, 4, 32).unwrap();
        AuthenticatedIdentity::dynamic(
            access_identity::PrincipalRef::new(
                authority.clone(),
                PrincipalId::new(principal).unwrap(),
                access_identity::PrincipalKind::ServiceAccount,
            ),
            vec![access_identity::GroupRef::new(
                authority,
                access_identity::GroupId::new("engineering").unwrap(),
            )],
            None,
            access_identity::IdentityStamp::new([stamp; 32]),
            Some(access_identity::IdentityAttachment::new(Arc::new(
                DynamicProductFacts(marker),
            ))),
            &limits,
        )
        .unwrap()
    }

    /// Records the identity seen by product preparation, then delegates.
    #[cfg(unix)]
    struct IdentityRecordingFactory {
        inner: Arc<dyn StandaloneRequestFactory>,
        prepared: Arc<std::sync::Mutex<Vec<IdentityContext>>>,
    }

    #[cfg(unix)]
    impl StandaloneRequestFactory for IdentityRecordingFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.prepared
                .lock()
                .unwrap()
                .push(ingress.identity().clone());
            self.inner.prepare(ingress)
        }
    }

    /// One dynamic admission source that retires each identity independently.
    #[cfg(unix)]
    struct DynamicOriginAdmission {
        first: (AuthenticatedIdentity, ForwardingCancellation),
        second: (AuthenticatedIdentity, ForwardingCancellation),
    }

    #[cfg(unix)]
    impl HttpIdentityAdmission for DynamicOriginAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(2).unwrap()
        }

        fn admit<'a>(
            &'a self,
            input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let (_, evidence, _, _) = input.into_parts();
            let crate::HttpIdentityEvidence::Ordinary { bearer, .. } = evidence else {
                panic!("ordinary test evidence");
            };
            let bearer = bearer.expect("test expects token");
            let (identity, retirement) = if bearer.expose(|bytes| bytes == ORIGIN_IDENTITY_BEARER_A)
            {
                &self.first
            } else if bearer.expose(|bytes| bytes == ORIGIN_IDENTITY_BEARER_B) {
                &self.second
            } else {
                return Box::pin(std::future::ready(Err(HttpIdentityAdmissionError::Invalid)));
            };
            Box::pin(std::future::ready(Ok(
                access_identity::AdmittedIdentity::authenticated(
                    identity.clone(),
                    Arc::new(retirement.clone()),
                )
                .into(),
            )))
        }
    }

    struct DiagnosticHttpIdentityAdmission {
        calls: AtomicUsize,
        result: Result<AuthenticatedIdentity, HttpIdentityAdmissionError>,
        denials: std::sync::Mutex<Vec<HttpAuthenticationAdmissionDenial>>,
        denial_contexts: std::sync::Mutex<Vec<HttpAuthenticationAdmissionContext>>,
        presentation_failures: std::sync::Mutex<
            Vec<(
                HttpAuthenticationAdmissionContext,
                crate::HttpIdentityPresentationFailure,
            )>,
        >,
    }

    #[cfg(unix)]
    struct OriginHttpIdentityAdmission {
        first: AuthenticatedIdentity,
        second: AuthenticatedIdentity,
    }

    #[cfg(unix)]
    impl HttpIdentityAdmission for OriginHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(2).unwrap()
        }

        fn admit<'a>(
            &'a self,
            input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                let (_, evidence, _, _) = input.into_parts();
                let crate::HttpIdentityEvidence::Ordinary { bearer, .. } = evidence else {
                    panic!("ordinary test evidence");
                };
                let bearer = bearer.expect("test expects token");
                let identity = if bearer.expose(|bytes| bytes == ORIGIN_IDENTITY_BEARER_A) {
                    self.first.clone()
                } else if bearer.expose(|bytes| bytes == ORIGIN_IDENTITY_BEARER_B) {
                    self.second.clone()
                } else {
                    return Box::pin(std::future::ready(Err(HttpIdentityAdmissionError::Invalid)));
                };
                Box::pin(std::future::ready(Ok(
                    access_identity::AdmittedIdentity::authenticated(
                        identity,
                        Arc::new(ForwardingCancellation::new()),
                    ),
                )))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    impl DiagnosticHttpIdentityAdmission {
        fn new(result: Result<AuthenticatedIdentity, HttpIdentityAdmissionError>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                result,
                denials: std::sync::Mutex::new(Vec::new()),
                denial_contexts: std::sync::Mutex::new(Vec::new()),
                presentation_failures: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn denials(&self) -> Vec<HttpAuthenticationAdmissionDenial> {
            self.denials.lock().unwrap().clone()
        }

        fn denial_contexts(&self) -> Vec<HttpAuthenticationAdmissionContext> {
            self.denial_contexts.lock().unwrap().clone()
        }

        fn assert_denial_contexts(
            &self,
            listener_mode: ListenerMode,
            transport: ListenerTransport,
        ) {
            assert_eq!(
                self.denial_contexts(),
                vec![HttpAuthenticationAdmissionContext::new(
                    listener_mode,
                    transport,
                )]
            );
        }
    }

    struct LifetimeHttpIdentityAdmission {
        identity: AuthenticatedIdentity,
        lifetime: ForwardingCancellation,
    }

    struct LifetimeAccessFlowAdmission {
        identity: AuthenticatedIdentity,
        lifetime: ForwardingCancellation,
    }

    impl AccessFlowAdmission<()> for LifetimeAccessFlowAdmission {
        type Facts = access_identity::AdmittedIdentity;
        type Error = std::convert::Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(std::future::ready(Ok(AccessFlowAdmissionOutcome::new(
                access_identity::AdmittedIdentity::authenticated(
                    self.identity.clone(),
                    Arc::new(self.lifetime.clone()),
                ),
                input.execution_context.cloned(),
            ))))
        }
    }

    struct NonAuthenticatedHttpIdentityAdmission(access_identity::IdentityState);

    impl HttpIdentityAdmission for NonAuthenticatedHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn admit<'a>(
            &'a self,
            _input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                let admitted = match self.0 {
                    access_identity::IdentityState::Disabled => {
                        access_identity::AdmittedIdentity::disabled()
                    }
                    access_identity::IdentityState::Anonymous => {
                        access_identity::AdmittedIdentity::anonymous()
                    }
                    access_identity::IdentityState::Authenticated => {
                        unreachable!("this test admission covers non-authenticated results")
                    }
                };
                Box::pin(std::future::ready(Ok(admitted)))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    impl HttpIdentityAdmission for LifetimeHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn admit<'a>(
            &'a self,
            _input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                Box::pin(std::future::ready(Ok(
                    access_identity::AdmittedIdentity::authenticated(
                        self.identity.clone(),
                        Arc::new(self.lifetime.clone()),
                    ),
                )))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    struct PendingIdentityFactory {
        started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    struct UnreachableIdentityFactory;

    impl StandaloneRequestFactory for UnreachableIdentityFactory {
        fn prepare(
            &self,
            _ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            panic!("non-authenticated bearer result reached product preparation")
        }
    }

    impl StandaloneRequestFactory for PendingIdentityFactory {
        fn prepare(
            &self,
            _ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            if let Some(started) = self.started.lock().unwrap().take() {
                let _ = started.send(());
            }
            Box::pin(std::future::pending())
        }
    }

    impl HttpIdentityAdmission for RecordingHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn admit<'a>(
            &'a self,
            input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                let (_, evidence, deadline, cancellation) = input.into_parts();
                let crate::HttpIdentityEvidence::Ordinary { bearer, .. } = evidence else {
                    panic!("ordinary test evidence");
                };
                let bearer = bearer.expect("test expects token");
                assert!(deadline > Instant::now());
                assert!(!cancellation.is_cancelled());
                assert!(bearer.expose(|bytes| bytes == TEST_IDENTITY_BEARER));
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::ready(match self.result.clone() {
                    Ok(identity) => Ok(access_identity::AdmittedIdentity::authenticated(
                        identity,
                        Arc::new(ForwardingCancellation::new()),
                    )),
                    Err(error) => Err(error),
                }))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    impl HttpIdentityAdmission for DiagnosticHttpIdentityAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn authentication_admission_denied(
            &self,
            context: HttpAuthenticationAdmissionContext,
            denial: HttpAuthenticationAdmissionDenial,
        ) {
            self.denial_contexts.lock().unwrap().push(context);
            self.denials.lock().unwrap().push(denial);
        }

        fn identity_presentation_failed(
            &self,
            context: HttpAuthenticationAdmissionContext,
            failure: crate::HttpIdentityPresentationFailure,
        ) {
            self.presentation_failures
                .lock()
                .unwrap()
                .push((context, failure));
        }

        fn admit<'a>(
            &'a self,
            _input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::ready(match self.result.clone() {
                    Ok(identity) => Ok(access_identity::AdmittedIdentity::authenticated(
                        identity,
                        Arc::new(ForwardingCancellation::new()),
                    )),
                    Err(error) => Err(error),
                }))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    async fn authenticated_test_identity() -> AuthenticatedIdentity {
        authenticated_test_identity_for("test-workload", TEST_IDENTITY_BEARER).await
    }

    async fn authenticated_test_identity_for(
        principal_name: &str,
        bearer: &[u8],
    ) -> AuthenticatedIdentity {
        authenticated_test_identity_in("aw", principal_name, bearer).await
    }

    async fn authenticated_test_identity_in(
        namespace: &str,
        principal_name: &str,
        bearer: &[u8],
    ) -> AuthenticatedIdentity {
        use access_identity::IdentityResolver as _;

        let fingerprint_key = access_identity::IdentityFingerprintKey::generate().unwrap();
        let authority = access_identity::AuthorityId::new(namespace).unwrap();
        let audience = access_identity::IdentityAudience::new("test-runtime").unwrap();
        let principal = access_identity::PrincipalId::new(principal_name).unwrap();
        let resolver = access_identity::StaticResolverBuilder::new(
            authority,
            audience.clone(),
            &fingerprint_key,
        )
        .principals(vec![access_identity::StaticPrincipal {
            id: principal.clone(),
            kind: access_identity::PrincipalKind::ServiceAccount,
        }])
        .tokens(vec![access_identity::StaticToken {
            id: access_identity::TokenId::new(principal_name).unwrap(),
            principal,
            bearer: SensitiveBearer::new(bearer).unwrap(),
        }])
        .build()
        .unwrap();
        let (_shutdown, cancellation) = live_request_cancellation();
        resolver
            .resolve(
                SensitiveBearer::new(bearer).unwrap(),
                &audience,
                Instant::now() + Duration::from_secs(1),
                &cancellation,
            )
            .await
            .unwrap()
    }

    struct IdentityCaptureFactory {
        calls: Arc<AtomicUsize>,
        identities: Arc<std::sync::Mutex<Vec<IdentityContext>>>,
    }

    impl StandaloneRequestFactory for IdentityCaptureFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let identity = ingress.identity().clone();
            assert!(
                ingress
                    .into_parts()
                    .7
                    .iter()
                    .all(|field| field.name().as_str() != HTTP_IDENTITY_TOKEN_HEADER
                        && field.name().as_str() != "proxy-authorization")
            );
            self.identities.lock().unwrap().push(identity);
            Box::pin(std::future::ready(Err(RuntimeError::RequestRejected)))
        }
    }

    async fn dispatch_identity_test_request(
        factory: &dyn StandaloneRequestFactory,
        admission: &dyn HttpIdentityAdmission,
        identity: ListenerIdentityContract,
        authority: ConnectionAuthority,
        request: Request<TestBody>,
    ) -> HandledResponse {
        let (_shutdown, cancellation) = live_request_cancellation();
        let evidence = authority.request_evidence();
        dispatch_request(
            RequestDispatch {
                factory,
                http_bearer_admission: admission,
                authentication_permits: Some(Arc::new(ConnectionAuthenticationAdmission {
                    permits: Arc::new(tokio::sync::Semaphore::new(1)),
                    limit: 1,
                })),
                authority: evidence,
                projection: local_projection(),
                connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                    IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity,
                identity_deadline: Some(Instant::now() + Duration::from_secs(1)),
                cancellation,
                upgrade_context: None,
            },
            request,
            &mut None,
        )
        .await
    }

    async fn assert_identity_failure_body(
        handled: HandledResponse,
        status: StatusCode,
        body: &'static [u8],
        close_connection: bool,
    ) {
        assert_eq!(handled.response.status(), status);
        assert_eq!(
            handled.response.headers().get(CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(handled.close_connection, close_connection);
        let actual = handled
            .response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(actual.as_ref(), body);
    }

    async fn authenticate_tcp_test_request(
        request: &mut Request<TestBody>,
        identity: ListenerIdentityContract,
        admission: &dyn HttpIdentityAdmission,
    ) -> Result<BoundIdentity, HttpIdentityFailure> {
        let (_shutdown, cancellation) = live_request_cancellation();
        authenticate_http_request(
            request,
            identity,
            ListenerMode::OriginHttps,
            ListenerTransport::Tcp,
            BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            admission,
            Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
            Some(Instant::now() + Duration::from_secs(1)),
            &cancellation,
        )
        .await
    }

    fn proxy_basic_header(username: &str, token: &[u8]) -> HeaderValue {
        let mut decoded = username.as_bytes().to_vec();
        decoded.push(b':');
        decoded.extend_from_slice(token);
        HeaderValue::from_str(&format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(decoded)
        ))
        .unwrap()
    }

    #[derive(Debug)]
    struct TestPeerBindings {
        expected_peer: std::net::IpAddr,
        binding: crate::HttpIngressBinding,
    }

    impl crate::HttpIngressBindingLookup for TestPeerBindings {
        fn lookup(&self, peer: std::net::IpAddr) -> crate::HttpIngressBinding {
            assert_eq!(peer, self.expected_peer);
            self.binding.clone()
        }
    }

    #[test]
    fn direct_bindings_use_canonical_peer_and_reconcile_context_without_admitting_identity() {
        let peer = "192.0.2.4".parse().unwrap();
        let projection = StandaloneIngressProjection::from_tcp(
            "[::ffff:192.0.2.4]:1234".parse().unwrap(),
            false,
        );
        let internal = ExecutionContext::new("internal").unwrap();
        let external = ExecutionContext::new("external").unwrap();
        for (static_context, bound_context, expected_context) in [
            (None, None, None),
            (Some(internal.clone()), None, Some(internal.clone())),
            (None, Some(external.clone()), Some(external.clone())),
            (
                Some(internal.clone()),
                Some(internal.clone()),
                Some(internal.clone()),
            ),
            (
                Some(internal.clone()),
                Some(external.clone()),
                Some(external.clone()),
            ),
        ] {
            let config = identity_listener_config(
                ListenerMode::ExplicitHttp,
                ListenerIdentityContract::disabled(),
            )
            .with_explicit_execution_context(static_context)
            .unwrap()
            .with_ingress_bindings(Arc::new(TestPeerBindings {
                expected_peer: peer,
                binding: crate::HttpIngressBinding::new(
                    Some(crate::HttpIngressPrincipal::new(
                        access_identity::AuthorityId::new("local").unwrap(),
                        PrincipalId::new("alice").unwrap(),
                    )),
                    bound_context,
                ),
            }))
            .unwrap();
            let (identity, context) = resolve_direct_ingress_evidence(
                &config,
                &projection,
                BoundIdentity::disabled(),
                None,
            )
            .unwrap();
            assert_eq!(context, expected_context);
            assert_eq!(identity.context.as_ref(), &IdentityContext::Disabled);
            let evidence = identity.direct_evidence.unwrap();
            let principal = evidence.peer_principal.unwrap();
            assert_eq!(principal.authority().as_str(), "local");
            assert_eq!(principal.id().as_str(), "alice");
        }
    }

    fn mapped_test_principal(identity: &AuthenticatedIdentity) -> crate::HttpIngressPrincipal {
        crate::HttpIngressPrincipal::new(
            identity.principal().authority().clone(),
            identity.principal().id().clone(),
        )
    }

    struct PeerEvidenceAdmission {
        admitted: AuthenticatedIdentity,
        expect_token: bool,
        calls: AtomicUsize,
    }
    impl HttpIdentityAdmission for PeerEvidenceAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            panic!("peer admission must not request credential capacity");
        }
        fn admit<'a>(
            &'a self,
            input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                assert_eq!(
                    input.peer_principal().unwrap(),
                    &mapped_test_principal(&self.admitted)
                );
                assert_eq!(input.bearer().is_some(), self.expect_token);
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::ready(Ok(
                    access_identity::AdmittedIdentity::authenticated(
                        self.admitted.clone(),
                        Arc::new(ForwardingCancellation::new()),
                    ),
                )))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    #[tokio::test]
    async fn peer_principal_namespace_survives_direct_and_combined_request_admission() {
        use crate::ListenerIdentitySource::{PeerIp, TokenAndPeerIp, TokenOrPeerIp};

        for namespace in ["first", "second"] {
            let admitted =
                authenticated_test_identity_in(namespace, "shared", TEST_IDENTITY_BEARER).await;
            for source in [PeerIp, TokenOrPeerIp, TokenAndPeerIp] {
                let token = source != PeerIp;
                let contract = ListenerIdentityContract::new(
                    ListenerIdentityMode::Required,
                    Some(source),
                    token.then_some(ListenerIdentityCarrier::AuthorizationBearer),
                )
                .unwrap();
                let config = identity_listener_config(ListenerMode::OriginHttps, contract)
                    .with_ingress_bindings(Arc::new(TestPeerBindings {
                        expected_peer: "192.0.2.4".parse().unwrap(),
                        binding: crate::HttpIngressBinding::new(
                            Some(mapped_test_principal(&admitted)),
                            None,
                        ),
                    }))
                    .unwrap();
                let projection =
                    StandaloneIngressProjection::from_tcp("192.0.2.4:1234".parse().unwrap(), false);
                let (connection, _) = resolve_direct_ingress_evidence(
                    &config,
                    &projection,
                    BoundIdentity::disabled(),
                    None,
                )
                .unwrap();
                let admission = PeerEvidenceAdmission {
                    admitted: admitted.clone(),
                    expect_token: token,
                    calls: AtomicUsize::new(0),
                };
                let mut request = Request::new(());
                if token {
                    request.headers_mut().insert(
                        AUTHORIZATION,
                        HeaderValue::from_str(&format!(
                            "Bearer {}",
                            std::str::from_utf8(TEST_IDENTITY_BEARER).unwrap()
                        ))
                        .unwrap(),
                    );
                }
                let permits = Arc::new(ConnectionAuthenticationAdmission::new(1));
                let (_shutdown, cancellation) = live_request_cancellation();
                let checked = authenticate_http_request(
                    &mut request,
                    contract,
                    ListenerMode::OriginHttps,
                    ListenerTransport::Tcp,
                    connection,
                    &admission,
                    token.then_some(&permits),
                    Some(Instant::now() + Duration::from_secs(1)),
                    &cancellation,
                )
                .await
                .unwrap();
                let principal = checked.context.authenticated().unwrap().principal();
                assert_eq!(principal.authority().as_str(), namespace);
                assert_eq!(principal.id().as_str(), "shared");
                assert_eq!(admission.calls.load(Ordering::SeqCst), 1);
                assert!(!request.headers().contains_key(AUTHORIZATION));
            }
        }
    }

    #[tokio::test]
    async fn peer_identity_is_resolved_per_request_and_frozen_after_admission() {
        let contract = ListenerIdentityContract::new(
            ListenerIdentityMode::Required,
            Some(crate::ListenerIdentitySource::PeerIp),
            None,
        )
        .unwrap();
        let admitted = authenticated_test_identity().await;
        let config = identity_listener_config(ListenerMode::OriginHttp, contract)
            .with_ingress_bindings(Arc::new(TestPeerBindings {
                expected_peer: "192.0.2.4".parse().unwrap(),
                binding: crate::HttpIngressBinding::new(
                    Some(mapped_test_principal(&admitted)),
                    None,
                ),
            }))
            .unwrap();
        let projection =
            StandaloneIngressProjection::from_tcp("192.0.2.4:1234".parse().unwrap(), false);
        let (connection, _) =
            resolve_direct_ingress_evidence(&config, &projection, BoundIdentity::disabled(), None)
                .unwrap();
        let admission = PeerEvidenceAdmission {
            admitted,
            expect_token: false,
            calls: AtomicUsize::new(0),
        };
        assert!(
            connection_authentication_permits(
                &config,
                ListenerTransport::Tcp,
                &connection,
                &admission
            )
            .is_none()
        );
        let (_shutdown, cancellation) = live_request_cancellation();
        for _ in 0..2 {
            let mut request = Request::builder()
                .header("x-forwarded-for", "203.0.113.77")
                .body(())
                .unwrap();
            let checked = authenticate_http_request(
                &mut request,
                contract,
                ListenerMode::OriginHttp,
                ListenerTransport::Tcp,
                connection.clone(),
                &admission,
                None,
                Some(Instant::now() + Duration::from_secs(1)),
                &cancellation,
            )
            .await
            .unwrap();
            assert!(checked.direct_evidence.is_none());
            assert!(checked.context.authenticated().is_some());
            let mut inner = Request::new(());
            authenticate_http_request(
                &mut inner,
                contract,
                ListenerMode::ExplicitHttps,
                ListenerTransport::Tcp,
                checked.clone(),
                &admission,
                None,
                Some(Instant::now() + Duration::from_secs(1)),
                &cancellation,
            )
            .await
            .unwrap();
            inner.headers_mut().insert(
                PROXY_AUTHORIZATION,
                proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
            );
            assert!(matches!(
                authenticate_http_request(
                    &mut inner,
                    contract,
                    ListenerMode::ExplicitHttps,
                    ListenerTransport::Tcp,
                    checked,
                    &admission,
                    None,
                    Some(Instant::now() + Duration::from_secs(1)),
                    &cancellation
                )
                .await,
                Err(HttpIdentityFailure::Forbidden)
            ));
        }
        assert_eq!(admission.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn direct_mapped_peer_still_allows_combined_request_token_admission() {
        let admitted = authenticated_test_identity().await;
        let mut connection = BoundIdentity::disabled();
        connection.direct_evidence = Some(DirectHttpEvidence {
            peer_principal: Some(mapped_test_principal(&admitted)),
        });
        let contract = ListenerIdentityContract::new(
            ListenerIdentityMode::Required,
            Some(crate::ListenerIdentitySource::TokenOrPeerIp),
            Some(ListenerIdentityCarrier::ProxyAuthorizationBasic),
        )
        .unwrap();
        let mut request = Request::builder()
            .header(
                PROXY_AUTHORIZATION,
                proxy_basic_header(admitted.principal().id().as_str(), TEST_IDENTITY_BEARER),
            )
            .body(())
            .unwrap();
        let admission = PeerEvidenceAdmission {
            admitted,
            expect_token: true,
            calls: AtomicUsize::new(0),
        };
        let permits = Arc::new(ConnectionAuthenticationAdmission::new(1));
        let (_shutdown, cancellation) = live_request_cancellation();
        let checked = authenticate_http_request(
            &mut request,
            contract,
            ListenerMode::ExplicitHttp,
            ListenerTransport::Tcp,
            connection,
            &admission,
            Some(&permits),
            Some(Instant::now() + Duration::from_secs(1)),
            &cancellation,
        )
        .await
        .unwrap();
        assert!(checked.direct_evidence.is_none());
        assert_eq!(admission.calls.load(Ordering::SeqCst), 1);
        assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
        assert_eq!(permits.permits.available_permits(), 1);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn combined_identity_failures_distinguish_missing_invalid_and_forbidden_evidence() {
        use crate::ListenerIdentitySource::{Token, TokenAndPeerIp, TokenOrPeerIp};
        use ListenerIdentityCarrier::{
            AuthorizationBearer, ProxyAuthorizationBasic, XAwIdentityToken,
        };
        for carrier in [
            ProxyAuthorizationBasic,
            AuthorizationBearer,
            XAwIdentityToken,
        ] {
            for (source, mode, peer_mapped, credential_present, error) in [
                (
                    Token,
                    ListenerIdentityMode::Required,
                    false,
                    false,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    TokenOrPeerIp,
                    ListenerIdentityMode::Required,
                    false,
                    false,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    TokenAndPeerIp,
                    ListenerIdentityMode::Required,
                    true,
                    false,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    TokenAndPeerIp,
                    ListenerIdentityMode::Optional,
                    true,
                    false,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    Token,
                    ListenerIdentityMode::Optional,
                    true,
                    true,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    TokenOrPeerIp,
                    ListenerIdentityMode::Optional,
                    true,
                    true,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    TokenAndPeerIp,
                    ListenerIdentityMode::Optional,
                    true,
                    true,
                    HttpIdentityAdmissionError::Invalid,
                ),
                (
                    TokenOrPeerIp,
                    ListenerIdentityMode::Required,
                    true,
                    true,
                    HttpIdentityAdmissionError::Forbidden,
                ),
                (
                    TokenAndPeerIp,
                    ListenerIdentityMode::Required,
                    false,
                    true,
                    HttpIdentityAdmissionError::Forbidden,
                ),
                (
                    TokenOrPeerIp,
                    ListenerIdentityMode::Optional,
                    true,
                    true,
                    HttpIdentityAdmissionError::Unavailable,
                ),
            ] {
                let contract =
                    ListenerIdentityContract::new(mode, Some(source), Some(carrier)).unwrap();
                let admission = DiagnosticHttpIdentityAdmission::new(Err(error));
                let mut connection = BoundIdentity::disabled();
                connection.direct_evidence = Some(DirectHttpEvidence {
                    peer_principal: peer_mapped.then(|| {
                        crate::HttpIngressPrincipal::new(
                            access_identity::AuthorityId::new("aw").unwrap(),
                            PrincipalId::new("test-workload").unwrap(),
                        )
                    }),
                });
                let mut request = Request::new(());
                if credential_present {
                    match carrier {
                        ProxyAuthorizationBasic => {
                            request.headers_mut().insert(
                                PROXY_AUTHORIZATION,
                                proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
                            );
                        }
                        AuthorizationBearer => {
                            request.headers_mut().insert(
                                AUTHORIZATION,
                                HeaderValue::from_str(&format!(
                                    "Bearer {}",
                                    std::str::from_utf8(TEST_IDENTITY_BEARER).unwrap()
                                ))
                                .unwrap(),
                            );
                        }
                        XAwIdentityToken => {
                            request.headers_mut().insert(
                                HTTP_IDENTITY_TOKEN_HEADER,
                                HeaderValue::from_bytes(TEST_IDENTITY_BEARER).unwrap(),
                            );
                        }
                    }
                }
                let listener_mode = if carrier == AuthorizationBearer {
                    ListenerMode::OriginHttps
                } else {
                    ListenerMode::ExplicitHttps
                };
                let permits = Arc::new(ConnectionAuthenticationAdmission::new(1));
                let (_shutdown, cancellation) = live_request_cancellation();
                let failure = authenticate_http_request(
                    &mut request,
                    contract,
                    listener_mode,
                    ListenerTransport::Tcp,
                    connection,
                    &admission,
                    Some(&permits),
                    Some(Instant::now() + Duration::from_secs(1)),
                    &cancellation,
                )
                .await
                .unwrap_err();
                // Missing token-only evidence is selected before the product callback.
                assert_eq!(
                    admission.calls.load(Ordering::SeqCst),
                    usize::from(source != Token || credential_present)
                );
                let (status, body, challenge) = match error {
                    HttpIdentityAdmissionError::Invalid => {
                        let body: &'static [u8] = if credential_present {
                            b"identity invalid\n"
                        } else {
                            b"identity required\n"
                        };
                        let (status, challenge) = match carrier {
                            ProxyAuthorizationBasic => (
                                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                                Some((PROXY_AUTHENTICATE, "Basic realm=\"Access\"")),
                            ),
                            AuthorizationBearer => {
                                (StatusCode::UNAUTHORIZED, Some((WWW_AUTHENTICATE, "Bearer")))
                            }
                            XAwIdentityToken => (StatusCode::FORBIDDEN, None),
                        };
                        (status, body, challenge)
                    }
                    HttpIdentityAdmissionError::Forbidden => (
                        StatusCode::FORBIDDEN,
                        b"identity invalid\n".as_slice(),
                        None,
                    ),
                    HttpIdentityAdmissionError::Unavailable => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        b"service unavailable\n".as_slice(),
                        None,
                    ),
                    HttpIdentityAdmissionError::ResourceDenied(_) => unreachable!(),
                };
                let response = identity_failure_response(failure, HttpVersion::Http11, None);
                for name in [PROXY_AUTHENTICATE, WWW_AUTHENTICATE] {
                    let expected = challenge
                        .as_ref()
                        .filter(|(header, _)| *header == name)
                        .map(|(_, value)| *value);
                    assert_eq!(
                        response
                            .response
                            .headers()
                            .get(&name)
                            .map(|value| value.to_str().unwrap()),
                        expected
                    );
                }
                assert_identity_failure_body(response, status, body, true).await;
                assert_eq!(permits.permits.available_permits(), 1);
            }
        }
    }

    #[tokio::test]
    async fn binding_context_takes_precedence_on_an_identity_disabled_listener() {
        let peer = "192.0.2.4:1234".parse::<std::net::SocketAddr>().unwrap();
        let bound = ExecutionContext::new("bound").unwrap();
        let config = identity_listener_config(
            ListenerMode::ExplicitHttp,
            ListenerIdentityContract::disabled(),
        )
        .with_explicit_execution_context(Some(ExecutionContext::new("default").unwrap()))
        .unwrap()
        .with_ingress_bindings(Arc::new(TestPeerBindings {
            expected_peer: peer.ip(),
            binding: crate::HttpIngressBinding::new(None, Some(bound.clone())),
        }))
        .unwrap();
        let (connection, context) = resolve_direct_ingress_evidence(
            &config,
            &StandaloneIngressProjection::from_tcp(peer, false),
            BoundIdentity::disabled(),
            None,
        )
        .unwrap();
        assert_eq!(context, Some(bound));
        let (_shutdown, cancellation) = live_request_cancellation();
        let result = authenticate_http_request(
            &mut Request::new(()),
            ListenerIdentityContract::disabled(),
            ListenerMode::ExplicitHttp,
            ListenerTransport::Tcp,
            connection,
            &DisabledHttpIdentityAdmission,
            None,
            Some(Instant::now() + Duration::from_secs(1)),
            &cancellation,
        )
        .await;
        assert!(result.is_ok());
    }

    #[test]
    fn proxy_basic_decoding_is_strict_and_bounded() {
        let valid = proxy_basic_header("test-workload", TEST_IDENTITY_BEARER);
        let (principal, bearer) = proxy_authorization_basic(&valid).unwrap();
        assert_eq!(principal.as_str(), "test-workload");
        assert!(bearer.expose(|value| value == TEST_IDENTITY_BEARER));
        for value in [
            HeaderValue::from_static("Bearer abc"),
            HeaderValue::from_static("Basic !!!="),
            HeaderValue::from_static("Basic YTpi, YTpi"),
            HeaderValue::from_static("Basic  YTpi"),
            HeaderValue::from_static("Basic YTpi="),
            proxy_basic_header("", TEST_IDENTITY_BEARER),
            proxy_basic_header("anonymous", TEST_IDENTITY_BEARER),
            proxy_basic_header("with space", TEST_IDENTITY_BEARER),
            proxy_basic_header(&"u".repeat(257), TEST_IDENTITY_BEARER),
            proxy_basic_header("test-workload", b"short"),
            proxy_basic_header(
                "test-workload",
                &[b'a'; access_identity::MAX_BEARER_LEN + 1],
            ),
            proxy_basic_header("test-workload", b"abcdefghijklmnopqrstuvwxyzABCDE:"),
            HeaderValue::from_str(&format!(
                "Basic {}",
                "A".repeat(MAX_PROXY_BASIC_ENCODED + 4)
            ))
            .unwrap(),
        ] {
            assert!(proxy_authorization_basic(&value).is_none());
        }
        let maximum =
            proxy_basic_header(&"u".repeat(256), &[b'a'; access_identity::MAX_BEARER_LEN]);
        assert!(proxy_authorization_basic(&maximum).is_some());
        let canonical = valid.to_str().unwrap();
        let unpadded = HeaderValue::from_str(canonical.trim_end_matches('=')).unwrap();
        assert!(proxy_authorization_basic(&unpadded).is_none());
    }

    #[tokio::test]
    async fn proxy_basic_requires_resolved_username_and_preserves_origin_authorization() {
        let calls = Arc::new(AtomicUsize::new(0));
        let admission = RecordingHttpIdentityAdmission {
            calls: Arc::clone(&calls),
            result: Ok(authenticated_test_identity().await),
        };
        for (username, accepted) in [
            ("test-workload", true),
            ("other-workload", false),
            ("Test-workload", false),
        ] {
            let mut request = Request::builder()
                .header(
                    PROXY_AUTHORIZATION,
                    proxy_basic_header(username, TEST_IDENTITY_BEARER),
                )
                .header(AUTHORIZATION, "Bearer provider-secret")
                .body(TestBody::empty())
                .unwrap();
            let result = authenticate_tcp_test_request(
                &mut request,
                ListenerIdentityContract::required_proxy_authorization_basic(),
                &admission,
            )
            .await;
            assert_eq!(result.is_ok(), accepted);
            assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
            assert_eq!(request.headers()[AUTHORIZATION], "Bearer provider-secret");
            if let Ok(identity) = result {
                assert_eq!(
                    identity
                        .context
                        .authenticated()
                        .unwrap()
                        .principal()
                        .id()
                        .as_str(),
                    username
                );
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn proxy_basic_missing_invalid_duplicate_and_mixed_credentials_fail_closed() {
        let calls = Arc::new(AtomicUsize::new(0));
        let admission = RecordingHttpIdentityAdmission {
            calls: Arc::clone(&calls),
            result: Ok(authenticated_test_identity().await),
        };
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for case in 0..4 {
                let mut request = Request::builder()
                    .version(version)
                    .body(TestBody::empty())
                    .unwrap();
                if case != 0 {
                    request.headers_mut().insert(
                        PROXY_AUTHORIZATION,
                        proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
                    );
                }
                match case {
                    1 => {
                        request
                            .headers_mut()
                            .insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic !!!"));
                    }
                    2 => {
                        request.headers_mut().append(
                            PROXY_AUTHORIZATION,
                            proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
                        );
                    }
                    3 => {
                        request.headers_mut().insert(
                            HTTP_IDENTITY_TOKEN_HEADER,
                            HeaderValue::from_static("competing-carrier"),
                        );
                    }
                    _ => {}
                }
                let failure = authenticate_tcp_test_request(
                    &mut request,
                    ListenerIdentityContract::required_proxy_authorization_basic(),
                    &admission,
                )
                .await
                .unwrap_err();
                let handled =
                    identity_failure_response(failure, neutral_version(version).unwrap(), None);
                assert_eq!(
                    handled.response.headers()[PROXY_AUTHENTICATE],
                    "Basic realm=\"Access\""
                );
                assert!(!handled.response.headers().contains_key(WWW_AUTHENTICATE));
                assert_identity_failure_body(
                    handled,
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    if case == 0 {
                        b"identity required\n"
                    } else {
                        b"identity invalid\n"
                    },
                    version == Version::HTTP_11,
                )
                .await;
                assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
                assert!(!request.headers().contains_key(HTTP_IDENTITY_TOKEN_HEADER));
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let mut absent = Request::new(TestBody::empty());
        let identity = authenticate_tcp_test_request(
            &mut absent,
            ListenerIdentityContract::optional_proxy_authorization_basic(),
            &admission,
        )
        .await
        .unwrap();
        assert_eq!(identity.context(), &IdentityContext::Anonymous);
    }

    #[tokio::test]
    async fn proxy_basic_inherited_identity_retains_retirement_and_rejects_reauthentication() {
        let lifetime = ForwardingCancellation::new();
        let admission = LifetimeHttpIdentityAdmission {
            identity: authenticated_test_identity().await,
            lifetime: lifetime.clone(),
        };
        let mut outer = Request::builder()
            .method("CONNECT")
            .header(
                PROXY_AUTHORIZATION,
                proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
            )
            .body(TestBody::empty())
            .unwrap();
        let inherited = authenticate_tcp_test_request(
            &mut outer,
            ListenerIdentityContract::required_proxy_authorization_basic(),
            &admission,
        )
        .await
        .unwrap();
        let (_shutdown, cancellation) = live_request_cancellation();
        for with_credentials in [false, true] {
            let mut inner = Request::builder()
                .header(AUTHORIZATION, "Bearer provider-secret")
                .body(TestBody::empty())
                .unwrap();
            if with_credentials {
                inner.headers_mut().insert(
                    PROXY_AUTHORIZATION,
                    proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
                );
            }
            let result = authenticate_http_request(
                &mut inner,
                ListenerIdentityContract::required_proxy_authorization_basic(),
                ListenerMode::ExplicitHttps,
                ListenerTransport::Tcp,
                inherited.clone(),
                &DISABLED_HTTP_BEARER_ADMISSION,
                None,
                None,
                &cancellation,
            )
            .await;
            assert!(!inner.headers().contains_key(PROXY_AUTHORIZATION));
            assert_eq!(inner.headers()[AUTHORIZATION], "Bearer provider-secret");
            if with_credentials {
                assert!(matches!(
                    result,
                    Err(HttpIdentityFailure::Invalid(
                        ListenerIdentityCarrier::ProxyAuthorizationBasic
                    ))
                ));
            } else {
                assert_eq!(result.unwrap().context(), inherited.context());
            }
        }
        lifetime.cancel();
        assert!(inherited.lifetime.is_cancelled());
    }

    async fn subject_admission_failure(
        mut request: Request<()>,
        admission: &dyn HttpIdentityAdmission,
    ) -> HandledResponse {
        let contract = ListenerIdentityContract::required_authorization_bearer()
            .with_subject_header("x-private-subject")
            .unwrap();
        let (_shutdown, cancellation) = live_request_cancellation();
        let permits = Arc::new(ConnectionAuthenticationAdmission {
            permits: Arc::new(tokio::sync::Semaphore::new(1)),
            limit: 1,
        });
        let failure = authenticate_http_request(
            &mut request,
            contract,
            ListenerMode::OriginHttps,
            ListenerTransport::Tcp,
            BoundIdentity::disabled(),
            admission,
            Some(&permits),
            Some(Instant::now() + Duration::from_secs(1)),
            &cancellation,
        )
        .await
        .unwrap_err();
        identity_failure_response(failure, HttpVersion::Http11, None)
    }

    #[tokio::test]
    async fn invalid_subject_mode_bearers_are_unauthorized_at_every_length_boundary() {
        let admission =
            DiagnosticHttpIdentityAdmission::new(Err(HttpIdentityAdmissionError::Invalid));
        for token in [
            "invalid".to_owned(),
            "a".repeat(31),
            "a".repeat(32),
            "a".repeat(4096),
            "a".repeat(4097),
        ] {
            let request = Request::builder()
                .header("x-private-subject", "alice")
                .header("authorization", format!("Bearer {token}"))
                .body(())
                .unwrap();
            let failure = subject_admission_failure(request, &admission).await;
            assert_eq!(failure.response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(failure.response.headers()[WWW_AUTHENTICATE], "Bearer");
            assert_eq!(failure.response.headers()[CACHE_CONTROL], "no-store");
        }
        assert_eq!(admission.calls.load(Ordering::SeqCst), 2);
        assert_eq!(admission.presentation_failures.lock().unwrap().len(), 3);
        let missing = Request::builder()
            .header("x-private-subject", "alice")
            .body(())
            .unwrap();
        assert_eq!(
            subject_admission_failure(missing, &admission)
                .await
                .response
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            *admission.presentation_failures.lock().unwrap(),
            vec![
                (
                    HttpAuthenticationAdmissionContext::new(
                        ListenerMode::OriginHttps,
                        ListenerTransport::Tcp,
                    ),
                    crate::HttpIdentityPresentationFailure::CallerInvalid,
                );
                4
            ]
        );
    }

    #[tokio::test]
    async fn malformed_subjects_and_competing_fields_are_bad_request() {
        let admission =
            DiagnosticHttpIdentityAdmission::new(Err(HttpIdentityAdmissionError::Invalid));
        for subject in [None, Some(""), Some("not/a/username")] {
            let mut request = Request::builder()
                .header("authorization", format!("Bearer {}", "a".repeat(32)))
                .body(())
                .unwrap();
            if let Some(subject) = subject {
                request
                    .headers_mut()
                    .insert("x-private-subject", HeaderValue::from_str(subject).unwrap());
            }
            let failure = subject_admission_failure(request, &admission).await;
            assert_eq!(failure.response.status(), StatusCode::BAD_REQUEST);
            assert!(!failure.response.headers().contains_key(WWW_AUTHENTICATE));
        }
        let duplicate = Request::builder()
            .header("x-private-subject", "alice")
            .header("authorization", format!("Bearer {}", "a".repeat(32)))
            .header("authorization", format!("Bearer {}", "b".repeat(32)))
            .body(())
            .unwrap();
        assert_eq!(
            subject_admission_failure(duplicate, &admission)
                .await
                .response
                .status(),
            StatusCode::BAD_REQUEST
        );
        let competing = Request::builder()
            .header("x-private-subject", "alice")
            .header("authorization", format!("Bearer {}", "a".repeat(32)))
            .header(HTTP_IDENTITY_TOKEN_HEADER, "a".repeat(32))
            .body(())
            .unwrap();
        assert_eq!(
            subject_admission_failure(competing, &admission)
                .await
                .response
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(admission.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *admission.presentation_failures.lock().unwrap(),
            [
                crate::HttpIdentityPresentationFailure::SubjectInvalid,
                crate::HttpIdentityPresentationFailure::SubjectInvalid,
                crate::HttpIdentityPresentationFailure::SubjectInvalid,
                crate::HttpIdentityPresentationFailure::CallerInvalid,
                crate::HttpIdentityPresentationFailure::SubjectInvalid,
            ]
            .map(|failure| (
                HttpAuthenticationAdmissionContext::new(
                    ListenerMode::OriginHttps,
                    ListenerTransport::Tcp,
                ),
                failure,
            ))
        );
    }

    struct ProvenanceAdmission {
        caller: AuthenticatedIdentity,
        asserted: bool,
    }
    impl HttpIdentityAdmission for ProvenanceAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }
        fn admit<'a>(
            &'a self,
            input: HttpIdentityAdmissionInput<'a>,
        ) -> BoxFuture<'a, Result<crate::HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>
        {
            let (_, evidence, _, _) = input.into_parts();
            let (bearer, subject) = match evidence {
                crate::HttpIdentityEvidence::Ordinary { bearer, .. } => (bearer.unwrap(), None),
                crate::HttpIdentityEvidence::AssertedSubject { bearer, subject } => {
                    (bearer, Some(subject))
                }
            };
            let caller = access_identity::AdmittedIdentity::authenticated_bearer(
                self.caller.clone(),
                Arc::new(ForwardingCancellation::new()),
                access_identity::IdentityTokenHash::from_bearer(&bearer),
            );
            let result = if self.asserted {
                crate::HttpIdentityAdmissionResult::asserted(
                    caller,
                    access_identity::AdmittedIdentity::authenticated(
                        self.caller.clone(),
                        Arc::new(ForwardingCancellation::new()),
                    ),
                    access_identity::AuthorityId::new("listener").unwrap(),
                    access_identity::AuthorityId::new("namespace").unwrap(),
                    subject.unwrap(),
                    access_identity::AssertedSubjectDisposition::Caller,
                    access_identity::AssertedSubjectGeneration::fresh().unwrap(),
                    Arc::new(ForwardingCancellation::new()),
                )
                .unwrap()
            } else {
                caller.into()
            };
            Box::pin(std::future::ready(Ok(result)))
        }
    }

    struct ProvenanceFactory {
        calls: AtomicUsize,
        asserted: bool,
    }
    impl StandaloneRequestFactory for ProvenanceFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            assert_eq!(
                ingress.identity_provenance().asserted_subject().is_some(),
                self.asserted
            );
            assert_eq!(
                ingress.identity_provenance().bearer_fingerprint().is_some(),
                !self.asserted
            );
            if self.asserted {
                assert_eq!(
                    ingress
                        .identity_provenance()
                        .asserted_subject()
                        .unwrap()
                        .name()
                        .expose(str::to_owned),
                    "private-name"
                );
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Err(RuntimeError::RequestRejected)))
        }
    }

    #[tokio::test]
    async fn ordinary_and_asserted_provenance_reach_factory_before_preparation() {
        let caller = authenticated_test_identity().await;
        for asserted in [false, true] {
            let admission = ProvenanceAdmission {
                caller: caller.clone(),
                asserted,
            };
            let factory = ProvenanceFactory {
                calls: AtomicUsize::new(0),
                asserted,
            };
            let contract = ListenerIdentityContract::required_authorization_bearer();
            let contract = if asserted {
                contract.with_subject_header("x-private-subject").unwrap()
            } else {
                contract
            };
            for version in [Version::HTTP_11, Version::HTTP_2] {
                let mut builder = Request::builder()
                    .version(version)
                    .uri(if version == Version::HTTP_2 {
                        "https://example.test/resource"
                    } else {
                        "/resource"
                    })
                    .header("host", "example.test")
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            std::str::from_utf8(TEST_IDENTITY_BEARER).unwrap()
                        ),
                    );
                if asserted {
                    builder = builder.header("x-private-subject", "private-name");
                }
                let response = dispatch_identity_test_request(
                    &factory,
                    &admission,
                    contract,
                    ConnectionAuthority::OriginHttps,
                    builder.body(TestBody::empty()).unwrap(),
                )
                .await;
                assert_eq!(response.response.status(), StatusCode::BAD_REQUEST);
            }
            assert_eq!(factory.calls.load(Ordering::SeqCst), 2);
        }
    }

    struct TrailerMetadataFactory {
        values: std::sync::Mutex<Vec<bool>>,
    }
    impl StandaloneRequestFactory for TrailerMetadataFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.values
                .lock()
                .unwrap()
                .push(ingress.request_trailers_declared());
            Box::pin(std::future::ready(Err(RuntimeError::RequestRejected)))
        }
    }

    #[tokio::test]
    async fn trailer_declaration_survives_http1_and_http2_sanitization() {
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for declared in [false, true] {
                let factory = TrailerMetadataFactory {
                    values: std::sync::Mutex::new(vec![]),
                };
                let target = if version == Version::HTTP_2 {
                    "https://example.test/resource"
                } else {
                    "/resource"
                };
                let mut builder = Request::builder()
                    .version(version)
                    .uri(target)
                    .header("host", "example.test");
                if declared {
                    builder = builder.header("trailer", "x-final");
                }
                dispatch_identity_test_request(
                    &factory,
                    &DisabledHttpIdentityAdmission,
                    ListenerIdentityContract::disabled(),
                    ConnectionAuthority::OriginHttps,
                    builder.body(TestBody::empty()).unwrap(),
                )
                .await;
                assert_eq!(*factory.values.lock().unwrap(), vec![declared]);
            }
        }
    }

    #[tokio::test]
    async fn proxy_basic_http1_and_http2_admit_identity_before_product_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let identities = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory = IdentityCaptureFactory {
            calls: Arc::clone(&calls),
            identities: Arc::clone(&identities),
        };
        let admission = RecordingHttpIdentityAdmission {
            calls: Arc::new(AtomicUsize::new(0)),
            result: Ok(authenticated_test_identity().await),
        };
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let request = Request::builder()
                .version(version)
                .uri("http://example.test/resource")
                .header("host", "example.test")
                .header(
                    PROXY_AUTHORIZATION,
                    proxy_basic_header("test-workload", TEST_IDENTITY_BEARER),
                )
                .body(TestBody::empty())
                .unwrap();
            dispatch_identity_test_request(
                &factory,
                &admission,
                ListenerIdentityContract::required_proxy_authorization_basic(),
                ConnectionAuthority::ExplicitHttp,
                request,
            )
            .await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(identities.lock().unwrap().iter().all(|identity| {
            identity.authenticated().unwrap().principal().id().as_str() == "test-workload"
        }));
    }

    #[tokio::test]
    async fn http1_and_http2_bearers_are_consumed_before_product_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let identities = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory = IdentityCaptureFactory {
            calls: Arc::clone(&calls),
            identities: Arc::clone(&identities),
        };
        let authenticated = authenticated_test_identity().await;
        let admission_calls = Arc::new(AtomicUsize::new(0));
        let admission = RecordingHttpIdentityAdmission {
            calls: Arc::clone(&admission_calls),
            result: Ok(authenticated.clone()),
        };

        for (version, authority, target) in [
            (
                Version::HTTP_11,
                ConnectionAuthority::ExplicitHttp,
                "http://example.test/resource",
            ),
            (
                Version::HTTP_2,
                ConnectionAuthority::ExplicitHttp,
                "http://example.test/resource",
            ),
            (
                Version::HTTP_11,
                ConnectionAuthority::ExplicitHttps,
                "https://example.test/resource",
            ),
            (
                Version::HTTP_2,
                ConnectionAuthority::ExplicitHttps,
                "https://example.test/resource",
            ),
        ] {
            let request = Request::builder()
                .method("GET")
                .version(version)
                .uri(target)
                .header("host", "example.test")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap();
            let handled = Box::pin(dispatch_identity_test_request(
                &factory,
                &admission,
                ListenerIdentityContract::required_x_aw_identity_token(),
                authority,
                request,
            ))
            .await;
            assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        }

        assert_eq!(admission_calls.load(Ordering::SeqCst), 4);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(
            identities.lock().unwrap().as_slice(),
            [
                IdentityContext::Authenticated(authenticated.clone()),
                IdentityContext::Authenticated(authenticated.clone()),
                IdentityContext::Authenticated(authenticated.clone()),
                IdentityContext::Authenticated(authenticated)
            ]
            .as_slice()
        );
    }

    #[tokio::test]
    async fn missing_identity_matrix_is_closed_and_precedes_product_preparation() {
        for (mode, expected_identity) in [
            (
                ListenerIdentityContract::disabled(),
                Some(IdentityContext::Disabled),
            ),
            (
                ListenerIdentityContract::optional_x_aw_identity_token(),
                Some(IdentityContext::Anonymous),
            ),
            (
                ListenerIdentityContract::required_x_aw_identity_token(),
                None,
            ),
        ] {
            let mut request = Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri("http://example.test/resource")
                .body(TestBody::empty())
                .unwrap();
            let result = authenticate_http_request(
                &mut request,
                mode,
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &DISABLED_HTTP_BEARER_ADMISSION,
                Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                Some(Instant::now() + Duration::from_secs(1)),
                &disabled_request_cancellation(),
            )
            .await;
            match expected_identity {
                Some(expected) => assert_eq!(result.unwrap().as_ref(), &expected),
                None => assert_eq!(
                    result,
                    Err(HttpIdentityFailure::Required(
                        ListenerIdentityCarrier::XAwIdentityToken
                    ))
                ),
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let identities = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory = IdentityCaptureFactory {
            calls: Arc::clone(&calls),
            identities,
        };
        for version in [Version::HTTP_11, Version::HTTP_2] {
            let request = Request::builder()
                .method("GET")
                .version(version)
                .uri("http://example.test/resource")
                .header("host", "example.test")
                .body(TestBody::empty())
                .unwrap();
            let handled = Box::pin(dispatch_identity_test_request(
                &factory,
                &DISABLED_HTTP_BEARER_ADMISSION,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ConnectionAuthority::ExplicitHttp,
                request,
            ))
            .await;
            assert_identity_failure_body(
                handled,
                StatusCode::FORBIDDEN,
                b"identity required\n",
                version == Version::HTTP_11,
            )
            .await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn malformed_duplicate_disabled_and_second_carrier_presentations_are_invalid() {
        let authenticated = authenticated_test_identity().await;
        let cases = [
            (
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerTransport::Tcp,
                Arc::new(IdentityContext::Disabled),
                vec![b"short".as_slice()],
            ),
            (
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerTransport::Tcp,
                Arc::new(IdentityContext::Disabled),
                vec![TEST_IDENTITY_BEARER, TEST_IDENTITY_BEARER],
            ),
            (
                ListenerIdentityContract::disabled(),
                ListenerTransport::Tcp,
                Arc::new(IdentityContext::Disabled),
                vec![TEST_IDENTITY_BEARER],
            ),
            (
                ListenerIdentityContract::disabled(),
                ListenerTransport::AccessFlow,
                Arc::new(IdentityContext::Disabled),
                vec![TEST_IDENTITY_BEARER],
            ),
            (
                ListenerIdentityContract::optional_x_aw_identity_token(),
                ListenerTransport::AccessFlow,
                Arc::new(IdentityContext::Anonymous),
                vec![TEST_IDENTITY_BEARER],
            ),
            (
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerTransport::AccessFlow,
                Arc::new(IdentityContext::Authenticated(authenticated.clone())),
                vec![TEST_IDENTITY_BEARER],
            ),
            (
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerTransport::Tcp,
                Arc::new(IdentityContext::Authenticated(authenticated)),
                vec![TEST_IDENTITY_BEARER],
            ),
        ];
        for (mode, transport, connection_identity, values) in cases {
            let mut request = Request::builder()
                .method("GET")
                .uri("http://example.test/resource")
                .body(TestBody::empty())
                .unwrap();
            for value in values {
                request.headers_mut().append(
                    http::header::HeaderName::from_static(HTTP_IDENTITY_TOKEN_HEADER),
                    HeaderValue::from_bytes(value).unwrap(),
                );
            }
            assert_eq!(
                authenticate_http_request(
                    &mut request,
                    mode,
                    ListenerMode::ExplicitHttp,
                    transport,
                    BoundIdentity::from_context_for_test(connection_identity),
                    &DISABLED_HTTP_BEARER_ADMISSION,
                    Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                    Some(Instant::now() + Duration::from_secs(1)),
                    &disabled_request_cancellation(),
                )
                .await,
                Err(HttpIdentityFailure::Invalid(
                    ListenerIdentityCarrier::XAwIdentityToken
                ))
            );
            assert!(!request.headers().contains_key(HTTP_IDENTITY_TOKEN_HEADER));
        }
    }

    #[tokio::test]
    async fn authorization_bearer_contract_is_exact_consumed_and_challenged() {
        let contract = ListenerIdentityContract::required_authorization_bearer();
        let parsed = authorization_bearer(&HeaderValue::from_static(
            "bEaReR abcdefghijklmnopqrstuvwxyzABCDEF",
        ))
        .unwrap();
        assert!(parsed.expose(|bytes| bytes == TEST_IDENTITY_BEARER));
        let mut missing = Request::builder()
            .uri("https://example.test/resource")
            .body(TestBody::empty())
            .unwrap();
        let failure =
            authenticate_tcp_test_request(&mut missing, contract, &DISABLED_HTTP_BEARER_ADMISSION)
                .await
                .unwrap_err();
        assert_eq!(
            failure,
            HttpIdentityFailure::Required(ListenerIdentityCarrier::AuthorizationBearer)
        );
        let response = identity_failure_response(failure, HttpVersion::Http11, None);
        assert_eq!(response.response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.response.headers()[WWW_AUTHENTICATE], "Bearer");
        assert_eq!(response.response.headers()[CACHE_CONTROL], "no-store");

        for value in [
            "Basic abcdefghijklmnopqrstuvwxyzABCDEF",
            "Bearer\tabcdefghijklmnopqrstuvwxyzABCDEF",
            "Bearer  abcdefghijklmnopqrstuvwxyzABCDEF",
            "Bearer",
        ] {
            let mut request = Request::builder()
                .uri("https://example.test/resource")
                .header(AUTHORIZATION, value)
                .body(TestBody::empty())
                .unwrap();
            assert_eq!(
                authenticate_tcp_test_request(
                    &mut request,
                    contract,
                    &DISABLED_HTTP_BEARER_ADMISSION,
                )
                .await,
                Err(HttpIdentityFailure::Invalid(
                    ListenerIdentityCarrier::AuthorizationBearer
                ))
            );
            assert!(!request.headers().contains_key(AUTHORIZATION));
        }

        let authenticated = authenticated_test_identity().await;
        let lifetime = ForwardingCancellation::new();
        let admission = LifetimeHttpIdentityAdmission {
            identity: authenticated.clone(),
            lifetime: lifetime.clone(),
        };
        let mut accepted = Request::builder()
            .uri("https://example.test/resource")
            .header(AUTHORIZATION, "bEaReR abcdefghijklmnopqrstuvwxyzABCDEF")
            .body(TestBody::empty())
            .unwrap();
        let identity = authenticate_tcp_test_request(&mut accepted, contract, &admission)
            .await
            .unwrap();
        assert_eq!(
            identity.as_ref(),
            &IdentityContext::Authenticated(authenticated)
        );
        assert!(!accepted.headers().contains_key(AUTHORIZATION));
    }

    #[tokio::test]
    async fn authorization_carrier_rejects_ambiguity_and_other_contracts_preserve_authorization() {
        let contract = ListenerIdentityContract::required_authorization_bearer();
        let mut duplicate = Request::builder()
            .uri("https://example.test/resource")
            .header(AUTHORIZATION, "Bearer abcdefghijklmnopqrstuvwxyzABCDEF")
            .header(AUTHORIZATION, "Bearer abcdefghijklmnopqrstuvwxyzABCDEF")
            .body(TestBody::empty())
            .unwrap();
        assert_eq!(
            authenticate_tcp_test_request(
                &mut duplicate,
                contract,
                &DISABLED_HTTP_BEARER_ADMISSION,
            )
            .await,
            Err(HttpIdentityFailure::AmbiguousAuthorization)
        );
        assert!(!duplicate.headers().contains_key(AUTHORIZATION));

        let mut comma_joined = Request::builder()
            .uri("https://example.test/resource")
            .header(
                AUTHORIZATION,
                "Bearer abcdefghijklmnopqrstuvwxyzABCDEF, Bearer abcdefghijklmnopqrstuvwxyzABCDEF",
            )
            .body(TestBody::empty())
            .unwrap();
        assert_eq!(
            authenticate_tcp_test_request(
                &mut comma_joined,
                contract,
                &DISABLED_HTTP_BEARER_ADMISSION,
            )
            .await,
            Err(HttpIdentityFailure::AmbiguousAuthorization)
        );
        assert!(!comma_joined.headers().contains_key(AUTHORIZATION));

        let mut mixed = Request::builder()
            .uri("https://example.test/resource")
            .header(AUTHORIZATION, "Bearer abcdefghijklmnopqrstuvwxyzABCDEF")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let failure =
            authenticate_tcp_test_request(&mut mixed, contract, &DISABLED_HTTP_BEARER_ADMISSION)
                .await
                .unwrap_err();
        assert_eq!(
            failure,
            HttpIdentityFailure::Invalid(ListenerIdentityCarrier::XAwIdentityToken)
        );
        let handled = identity_failure_response(failure, HttpVersion::Http11, None);
        assert_eq!(handled.response.status(), StatusCode::FORBIDDEN);
        assert_eq!(handled.response.headers()[CACHE_CONTROL], "no-store");
        assert!(!handled.response.headers().contains_key(WWW_AUTHENTICATE));
        assert!(!mixed.headers().contains_key(AUTHORIZATION));
        assert!(!mixed.headers().contains_key(HTTP_IDENTITY_TOKEN_HEADER));

        let mut disabled = Request::builder()
            .uri("https://example.test/resource")
            .header(AUTHORIZATION, "Basic application-secret")
            .body(TestBody::empty())
            .unwrap();
        authenticate_tcp_test_request(
            &mut disabled,
            ListenerIdentityContract::disabled(),
            &DISABLED_HTTP_BEARER_ADMISSION,
        )
        .await
        .unwrap();
        assert_eq!(
            disabled.headers()[AUTHORIZATION],
            "Basic application-secret"
        );

        let authenticated = authenticated_test_identity().await;
        let lifetime = ForwardingCancellation::new();
        let admission = LifetimeHttpIdentityAdmission {
            identity: authenticated,
            lifetime: lifetime.clone(),
        };
        let mut x_aw = Request::builder()
            .uri("https://example.test/resource")
            .header(AUTHORIZATION, "Bearer application-secret")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        authenticate_tcp_test_request(
            &mut x_aw,
            ListenerIdentityContract::required_x_aw_identity_token(),
            &admission,
        )
        .await
        .unwrap();
        assert_eq!(x_aw.headers()[AUTHORIZATION], "Bearer application-secret");
        assert!(!x_aw.headers().contains_key(HTTP_IDENTITY_TOKEN_HEADER));
    }

    #[tokio::test]
    async fn authorization_bearer_is_rejected_when_identity_is_already_bound() {
        let authenticated = authenticated_test_identity().await;
        for transport in [ListenerTransport::Tcp, ListenerTransport::AccessFlow] {
            let mut request = Request::builder()
                .uri("https://example.test/resource")
                .header(AUTHORIZATION, "Bearer abcdefghijklmnopqrstuvwxyzABCDEF")
                .body(TestBody::empty())
                .unwrap();
            let failure = authenticate_http_request(
                &mut request,
                ListenerIdentityContract::required_authorization_bearer(),
                ListenerMode::OriginHttps,
                transport,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Authenticated(
                    authenticated.clone(),
                ))),
                &DISABLED_HTTP_BEARER_ADMISSION,
                Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                Some(Instant::now() + Duration::from_secs(1)),
                &disabled_request_cancellation(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                failure,
                HttpIdentityFailure::Invalid(ListenerIdentityCarrier::AuthorizationBearer)
            );
            let handled = identity_failure_response(failure, HttpVersion::Http11, None);
            assert_eq!(handled.response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(handled.response.headers()[WWW_AUTHENTICATE], "Bearer");
            assert!(!request.headers().contains_key(AUTHORIZATION));
        }
    }

    #[tokio::test]
    async fn access_flow_connect_rejects_a_second_identity_carrier_before_product_work() {
        let authenticated = authenticated_test_identity().await;
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(30)))
                .unwrap();
        let services = SharedHttpServices {
            http_bearer_admission: disabled_http_bearer_admission(),
            factory: Arc::new(UnreachableIdentityFactory),
            upgrade_runtime: Arc::clone(&upgrade_runtime),
            connect_mitm_tls: None,
        };
        for (mode, context) in [
            (
                ListenerIdentityContract::disabled(),
                IdentityContext::Disabled,
            ),
            (
                ListenerIdentityContract::optional_x_aw_identity_token(),
                IdentityContext::Anonymous,
            ),
            (
                ListenerIdentityContract::required_x_aw_identity_token(),
                IdentityContext::Authenticated(authenticated.clone()),
            ),
        ] {
            let request = Request::builder()
                .method("CONNECT")
                .version(Version::HTTP_11)
                .uri("example.test:443")
                .header("host", "example.test:443")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap();
            let result = evaluate_connect_request(
                &services,
                &ConnectionAuthority::ExplicitHttp,
                local_projection(),
                ListenerMode::ExplicitHttp,
                ListenerTransport::AccessFlow,
                false,
                mode,
                BoundIdentity::from_context_for_test(Arc::new(context)),
                None,
                Some(Instant::now() + Duration::from_secs(1)),
                &disabled_request_cancellation(),
                None,
                request,
            )
            .await;
            let Err(handled) = result else {
                panic!("second CONNECT carrier was accepted");
            };
            assert_identity_failure_body(
                handled,
                StatusCode::FORBIDDEN,
                b"identity invalid\n",
                true,
            )
            .await;
        }
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn bearer_failures_deadlines_and_cancellation_map_to_sanitized_responses() {
        for (failure, status, body) in [
            (
                HttpIdentityAdmissionError::Invalid,
                StatusCode::FORBIDDEN,
                b"identity invalid\n".as_slice(),
            ),
            (
                HttpIdentityAdmissionError::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                b"service unavailable\n".as_slice(),
            ),
        ] {
            let admission = RecordingHttpIdentityAdmission {
                calls: Arc::new(AtomicUsize::new(0)),
                result: Err(failure),
            };
            let mut request = Request::builder()
                .method("GET")
                .uri("http://example.test/resource")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap();
            let (_shutdown, cancellation) = live_request_cancellation();
            let result = authenticate_http_request(
                &mut request,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &admission,
                Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                Some(Instant::now() + Duration::from_secs(1)),
                &cancellation,
            )
            .await;
            let expected = if failure == HttpIdentityAdmissionError::Invalid {
                HttpIdentityFailure::Invalid(ListenerIdentityCarrier::XAwIdentityToken)
            } else {
                HttpIdentityFailure::Unavailable
            };
            assert_eq!(result, Err(expected));
            assert_identity_failure_body(
                identity_failure_response(expected, HttpVersion::Http11, None),
                status,
                body,
                true,
            )
            .await;
        }

        let admission_calls = Arc::new(AtomicUsize::new(0));
        let admission = RecordingHttpIdentityAdmission {
            calls: Arc::clone(&admission_calls),
            result: Ok(authenticated_test_identity().await),
        };
        for cancellation in [false, true] {
            let mut request = Request::builder()
                .method("GET")
                .uri("http://example.test/resource")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap();
            let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(cancellation);
            let request_cancellation =
                HttpRequestCancellation::new(ConnectionShutdown::test(cancel_rx));
            let result = authenticate_http_request(
                &mut request,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &admission,
                Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                if cancellation {
                    Some(Instant::now() + Duration::from_secs(1))
                } else {
                    Some(Instant::now())
                },
                &request_cancellation,
            )
            .await;
            assert_eq!(result, Err(HttpIdentityFailure::Unavailable));
            drop(cancel_tx);
        }
        assert_eq!(admission_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn present_bearer_cannot_resolve_to_disabled_or_anonymous_identity() {
        for mode in [
            ListenerIdentityContract::optional_x_aw_identity_token(),
            ListenerIdentityContract::required_x_aw_identity_token(),
        ] {
            for state in [
                access_identity::IdentityState::Disabled,
                access_identity::IdentityState::Anonymous,
            ] {
                let handled = dispatch_identity_test_request(
                    &UnreachableIdentityFactory,
                    &NonAuthenticatedHttpIdentityAdmission(state),
                    mode,
                    ConnectionAuthority::ExplicitHttp,
                    Request::builder()
                        .method("GET")
                        .version(Version::HTTP_11)
                        .uri("http://example.test/resource")
                        .header("host", "example.test")
                        .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                        .body(TestBody::empty())
                        .unwrap(),
                )
                .await;
                assert_identity_failure_body(
                    handled,
                    StatusCode::SERVICE_UNAVAILABLE,
                    b"service unavailable\n",
                    true,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn per_connection_auth_capacity_rejects_before_product_admission() {
        let calls = Arc::new(AtomicUsize::new(0));
        let admission = RecordingHttpIdentityAdmission {
            calls: Arc::clone(&calls),
            result: Ok(authenticated_test_identity().await),
        };
        let mut request = Request::builder()
            .method("GET")
            .uri("http://example.test/resource")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let permits = Arc::new(ConnectionAuthenticationAdmission::new(0));

        assert_eq!(
            authenticate_http_request(
                &mut request,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &admission,
                Some(&permits),
                Some(Instant::now() + Duration::from_secs(1)),
                &disabled_request_cancellation(),
            )
            .await,
            Err(HttpIdentityFailure::Unavailable)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn authentication_denials_preserve_exact_scope_snapshot_and_recover_capacity() {
        let admission =
            DiagnosticHttpIdentityAdmission::new(Ok(authenticated_test_identity().await));
        let permits = Arc::new(ConnectionAuthenticationAdmission::new(1));
        let held = Arc::clone(&permits.permits)
            .try_acquire_owned()
            .expect("hold sole connection authentication permit");
        let mut rejected = Request::builder()
            .method("GET")
            .uri("http://example.test/resource")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        assert_eq!(
            authenticate_http_request(
                &mut rejected,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerMode::ExplicitHttps,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &admission,
                Some(&permits),
                Some(Instant::now() + Duration::from_secs(1)),
                &disabled_request_cancellation(),
            )
            .await,
            Err(HttpIdentityFailure::Unavailable)
        );
        let denial = admission.denials()[0];
        assert_eq!(
            denial.scope(),
            crate::HttpAuthenticationResourceScope::Connection
        );
        assert_eq!(denial.current_usage(), 1);
        assert_eq!(denial.configured_limit(), 1);
        assert_eq!(denial.requested(), 1);
        admission.assert_denial_contexts(ListenerMode::ExplicitHttps, ListenerTransport::Tcp);
        assert_eq!(admission.calls.load(Ordering::SeqCst), 0);
        assert!(!format!("{denial:?}").contains("abcdefghijklmnopqrstuvwxyz"));

        drop(held);
        let mut admitted = Request::builder()
            .method("GET")
            .uri("http://example.test/resource")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let (_live_sender, live_cancellation) = live_request_cancellation();
        authenticate_http_request(
            &mut admitted,
            ListenerIdentityContract::required_x_aw_identity_token(),
            ListenerMode::ExplicitHttps,
            ListenerTransport::Tcp,
            BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            &admission,
            Some(&permits),
            Some(Instant::now() + Duration::from_secs(1)),
            &live_cancellation,
        )
        .await
        .expect("released connection capacity admits the next authentication");
        assert_eq!(admission.calls.load(Ordering::SeqCst), 1);
        assert_eq!(admission.denials().len(), 1);

        let global = HttpAuthenticationAdmissionDenial::global(7, 7, 1);
        let global_admission = DiagnosticHttpIdentityAdmission::new(Err(
            HttpIdentityAdmissionError::ResourceDenied(global),
        ));
        let mut globally_rejected = Request::builder()
            .method("GET")
            .uri("http://example.test/resource")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let (_global_sender, global_cancellation) = live_request_cancellation();
        assert_eq!(
            authenticate_http_request(
                &mut globally_rejected,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerMode::ExplicitHttps,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &global_admission,
                Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                Some(Instant::now() + Duration::from_secs(1)),
                &global_cancellation,
            )
            .await,
            Err(HttpIdentityFailure::Unavailable)
        );
        assert_eq!(global_admission.denials(), vec![global]);
        global_admission
            .assert_denial_contexts(ListenerMode::ExplicitHttps, ListenerTransport::Tcp);
        assert_eq!(
            global.scope(),
            crate::HttpAuthenticationResourceScope::Global
        );
    }

    #[tokio::test]
    async fn invalid_unavailable_cancelled_and_closed_authentication_are_not_resource_denials() {
        for error in [
            HttpIdentityAdmissionError::Invalid,
            HttpIdentityAdmissionError::Unavailable,
        ] {
            let admission = DiagnosticHttpIdentityAdmission::new(Err(error));
            let mut request = Request::builder()
                .method("GET")
                .uri("http://example.test/resource")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap();
            let (_live_sender, live_cancellation) = live_request_cancellation();
            let _ = authenticate_http_request(
                &mut request,
                ListenerIdentityContract::required_x_aw_identity_token(),
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                &admission,
                Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
                Some(Instant::now() + Duration::from_secs(1)),
                &live_cancellation,
            )
            .await;
            assert_eq!(
                admission.denials(),
                [] as [crate::http_identity::HttpAuthenticationAdmissionDenial; 0]
            );
        }

        let admission =
            DiagnosticHttpIdentityAdmission::new(Ok(authenticated_test_identity().await));
        let closed = Arc::new(ConnectionAuthenticationAdmission::new(1));
        closed.permits.close();
        let mut request = Request::builder()
            .method("GET")
            .uri("http://example.test/resource")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let _ = authenticate_http_request(
            &mut request,
            ListenerIdentityContract::required_x_aw_identity_token(),
            ListenerMode::ExplicitHttp,
            ListenerTransport::Tcp,
            BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            &admission,
            Some(&closed),
            Some(Instant::now() + Duration::from_secs(1)),
            &disabled_request_cancellation(),
        )
        .await;
        assert_eq!(
            admission.denials(),
            [] as [crate::http_identity::HttpAuthenticationAdmissionDenial; 0]
        );

        let cancellation_admission =
            DiagnosticHttpIdentityAdmission::new(Ok(authenticated_test_identity().await));
        let (_cancel_sender, cancel_receiver) = tokio::sync::watch::channel(true);
        let cancelled = HttpRequestCancellation::new(ConnectionShutdown::test(cancel_receiver));
        let mut cancelled_request = Request::builder()
            .method("GET")
            .uri("http://example.test/resource")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let _ = authenticate_http_request(
            &mut cancelled_request,
            ListenerIdentityContract::required_x_aw_identity_token(),
            ListenerMode::ExplicitHttp,
            ListenerTransport::Tcp,
            BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            &cancellation_admission,
            Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
            Some(Instant::now() + Duration::from_secs(1)),
            &cancelled,
        )
        .await;
        assert_eq!(
            cancellation_admission.denials(),
            [] as [crate::http_identity::HttpAuthenticationAdmissionDenial; 0]
        );
    }

    #[tokio::test]
    async fn generation_retirement_cancels_pending_product_preparation() {
        let lifetime = ForwardingCancellation::new();
        let admission = Arc::new(LifetimeHttpIdentityAdmission {
            identity: authenticated_test_identity().await,
            lifetime: lifetime.clone(),
        });
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let factory = Arc::new(PendingIdentityFactory {
            started: std::sync::Mutex::new(Some(started_tx)),
        });
        let task = tokio::spawn({
            let admission = Arc::clone(&admission);
            let factory = Arc::clone(&factory);
            async move {
                dispatch_identity_test_request(
                    factory.as_ref(),
                    admission.as_ref(),
                    ListenerIdentityContract::required_x_aw_identity_token(),
                    ConnectionAuthority::ExplicitHttp,
                    Request::builder()
                        .method("GET")
                        .version(Version::HTTP_11)
                        .uri("http://example.test/resource")
                        .header("host", "example.test")
                        .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                        .body(TestBody::empty())
                        .unwrap(),
                )
                .await
            }
        });
        started_rx.await.expect("factory preparation starts");
        lifetime.cancel();
        let handled = task.await.unwrap();
        assert_identity_failure_body(
            handled,
            StatusCode::SERVICE_UNAVAILABLE,
            b"service unavailable\n",
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn explicit_connect_authenticates_before_policy_and_returns_bound_identity() {
        let authenticated = authenticated_test_identity().await;
        let admission_calls = Arc::new(AtomicUsize::new(0));
        let admission: Arc<dyn HttpIdentityAdmission> = Arc::new(RecordingHttpIdentityAdmission {
            calls: Arc::clone(&admission_calls),
            result: Ok(authenticated.clone()),
        });
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
            calls: Arc::clone(&factory_calls),
            empty_success: true,
            close_connection: false,
            captured_identities: Some(Arc::clone(&captured)),
            execution_barrier: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let services = SharedHttpServices {
            http_bearer_admission: admission,
            factory,
            upgrade_runtime: Arc::clone(&upgrade_runtime),
            connect_mitm_tls: None,
        };
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
            .body(TestBody::empty())
            .unwrap();
        let (_shutdown, cancellation) = live_request_cancellation();
        let approval = match evaluate_connect_request(
            &services,
            &ConnectionAuthority::ExplicitHttp,
            local_projection(),
            ListenerMode::ExplicitHttp,
            ListenerTransport::Tcp,
            false,
            ListenerIdentityContract::required_x_aw_identity_token(),
            BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            None,
            Some(Instant::now() + Duration::from_secs(1)),
            &cancellation,
            Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
            request,
        )
        .await
        {
            Ok(approval) => approval,
            Err(handled) => panic!(
                "authenticated CONNECT was rejected with {}",
                handled.response.status()
            ),
        };

        assert_eq!(
            approval.identity.as_ref(),
            &IdentityContext::Authenticated(authenticated.clone())
        );
        assert_eq!(
            captured.lock().unwrap().as_slice(),
            [IdentityContext::Authenticated(authenticated)].as_slice()
        );
        assert_eq!(admission_calls.load(Ordering::SeqCst), 1);
        assert_eq!(factory_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            approval.resource_admission_request.request_id(),
            "connect-test"
        );
        assert_eq!(
            approval.resource_admission_request.effective_policy(),
            &EffectivePolicy::Default
        );
        drop(approval);
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn connect_identity_retirement_cancels_in_flight_product_execution_before_publication() {
        let lifetime = ForwardingCancellation::new();
        let admission: Arc<dyn HttpIdentityAdmission> = Arc::new(LifetimeHttpIdentityAdmission {
            identity: authenticated_test_identity().await,
            lifetime: lifetime.clone(),
        });
        let execution_barrier = Arc::new(tokio::sync::Barrier::new(2));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
            calls: Arc::new(AtomicUsize::new(0)),
            empty_success: true,
            close_connection: false,
            captured_identities: None,
            execution_barrier: Some(Arc::clone(&execution_barrier)),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let services = SharedHttpServices {
            http_bearer_admission: admission,
            factory,
            upgrade_runtime: Arc::clone(&upgrade_runtime),
            connect_mitm_tls: None,
        };
        let task = tokio::spawn(async move {
            let (_shutdown, cancellation) = live_request_cancellation();
            let permits = Arc::new(ConnectionAuthenticationAdmission::new(1));
            evaluate_connect_request(
                &services,
                &ConnectionAuthority::ExplicitHttp,
                local_projection(),
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                false,
                ListenerIdentityContract::required_x_aw_identity_token(),
                BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
                None,
                Some(Instant::now() + Duration::from_secs(1)),
                &cancellation,
                Some(&permits),
                Request::builder()
                    .method("CONNECT")
                    .version(Version::HTTP_11)
                    .uri("example.test:443")
                    .header("host", "example.test:443")
                    .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                    .body(TestBody::empty())
                    .unwrap(),
            )
            .await
        });

        execution_barrier.wait().await;
        lifetime.cancel();
        let Err(handled) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("identity retirement interrupts CONNECT execution")
            .unwrap()
        else {
            panic!("retired identity must not approve CONNECT");
        };
        assert_identity_failure_body(
            handled,
            StatusCode::SERVICE_UNAVAILABLE,
            b"service unavailable\n",
            true,
        )
        .await;
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn authenticated_connect_identity_reaches_inner_mitm_websocket_preparation() {
        let authenticated = authenticated_test_identity().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory = IdentityCaptureFactory {
            calls: Arc::clone(&calls),
            identities: Arc::clone(&captured),
        };
        let mut outer = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(())
            .unwrap();
        let target = reconcile_connect_outer_request(&mut outer).unwrap();
        let authority = ConnectionAuthority::ConnectMitm {
            target: Box::new(target),
            sni: None,
        };
        let request = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("/socket")
            .header("host", "example.test")
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(TestBody::empty())
            .unwrap();
        let (_shutdown, cancellation) = live_request_cancellation();
        let handled = dispatch_request(
            RequestDispatch {
                factory: &factory,
                http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                authentication_permits: None,
                authority: authority.request_evidence(),
                projection: local_projection(),
                connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                    IdentityContext::Authenticated(authenticated.clone()),
                )),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity: ListenerIdentityContract::required_x_aw_identity_token(),
                identity_deadline: Some(Instant::now() + Duration::from_secs(1)),
                cancellation,
                upgrade_context: None,
            },
            request,
            &mut None,
        )
        .await;

        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            captured.lock().unwrap().as_slice(),
            [IdentityContext::Authenticated(authenticated)].as_slice()
        );
    }

    #[test]
    fn forwarding_failure_contract_is_typed_by_category() {
        for (error, status, body) in [
            (
                ForwardingError::Timeout {
                    cause: crate::HttpTerminalCause::RequestTimeout,
                    deadline_millis: None,
                },
                StatusCode::GATEWAY_TIMEOUT,
                b"request timed out\n".as_slice(),
            ),
            (
                ForwardingError::Cancelled,
                StatusCode::SERVICE_UNAVAILABLE,
                b"service unavailable\n".as_slice(),
            ),
            (
                ForwardingError::Binding,
                StatusCode::INTERNAL_SERVER_ERROR,
                b"request failed\n".as_slice(),
            ),
            (
                ForwardingError::Header,
                StatusCode::INTERNAL_SERVER_ERROR,
                b"request failed\n".as_slice(),
            ),
            (
                ForwardingError::Network,
                StatusCode::BAD_GATEWAY,
                b"upstream failed\n".as_slice(),
            ),
            (
                ForwardingError::RequestRejected,
                StatusCode::BAD_GATEWAY,
                b"upstream failed\n".as_slice(),
            ),
            (
                ForwardingError::Tls,
                StatusCode::BAD_GATEWAY,
                b"upstream failed\n".as_slice(),
            ),
            (
                ForwardingError::Http,
                StatusCode::BAD_GATEWAY,
                b"upstream failed\n".as_slice(),
            ),
            (
                ForwardingError::Credential,
                StatusCode::INTERNAL_SERVER_ERROR,
                b"request failed\n".as_slice(),
            ),
            (
                ForwardingError::Upgrade,
                StatusCode::INTERNAL_SERVER_ERROR,
                b"request failed\n".as_slice(),
            ),
            (
                ForwardingError::Limit,
                StatusCode::INTERNAL_SERVER_ERROR,
                b"request failed\n".as_slice(),
            ),
            (
                ForwardingError::RequestBodyTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                b"request failed\n".as_slice(),
            ),
        ] {
            let failure = local_failure_response(error);
            assert_eq!(
                (failure.status(), failure.body().as_bytes()),
                (status.as_u16(), body)
            );
        }
    }

    #[test]
    fn quota_body_storage_forwarding_failure_has_fixed_retry_after_for_h1_and_h2() {
        let error = ForwardingError::BodyStorageCharge(
            crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
        );
        for version in [HttpVersion::Http11, HttpVersion::Http2] {
            let handled = HandledResponse::forwarding_failure(error, version);
            assert_eq!(handled.response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(handled.response.headers().get(RETRY_AFTER).unwrap(), "1");
            assert_eq!(handled.response.headers()[CACHE_CONTROL], "no-store");
        }
    }

    #[tokio::test]
    async fn forwarding_failure_response_has_one_typed_body_and_protocol_local_close() {
        for (version, close_connection) in
            [(HttpVersion::Http11, true), (HttpVersion::Http2, false)]
        {
            let handled = HandledResponse::forwarding_failure(ForwardingError::Network, version);
            assert_eq!(handled.response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(handled.close_connection, close_connection);
            assert_eq!(handled.disposition, RequestDisposition::Close);
            assert_eq!(
                handled.response.headers()[http::header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            assert_eq!(
                handled.response.headers()[http::header::CONTENT_LENGTH],
                "16"
            );
            assert_eq!(
                handled
                    .response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes(),
                b"upstream failed\n".as_slice()
            );
        }
    }

    #[tokio::test]
    async fn ordinary_failure_owner_survives_body_eof_and_releases_with_final_body_owner() {
        let drops = Arc::new(AtomicUsize::new(0));
        let sidecar = crate::OpaqueFinalOwner::new(DropCounter(Arc::clone(&drops)));
        let mut handled =
            HandledResponse::forwarding_failure(ForwardingError::Network, HttpVersion::Http11);
        handled
            .response
            .body_mut()
            .retain_body_owner(sidecar.boxed_handle());

        while std::future::poll_fn(|context| {
            Pin::new(handled.response.body_mut()).poll_frame(context)
        })
        .await
        .is_some()
        {}
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(sidecar);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(handled);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pre_101_failure_owner_releases_when_downstream_abandons_response() {
        let drops = Arc::new(AtomicUsize::new(0));
        let sidecar = crate::OpaqueFinalOwner::new(DropCounter(Arc::clone(&drops)));
        let mut handled = upgrade_failure_response(
            HttpUpgradeError::Admission,
            HttpVersion::Http11,
            &ConnectionClose::default(),
        );
        handled
            .response
            .body_mut()
            .retain_body_owner(sidecar.boxed_handle());

        drop(sidecar);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(handled);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ready_shutdown_terminalizes_a_preloaded_upgrade_handoff() {
        let runtime = UpgradeRuntime::try_new(UpgradeRuntimeLimits::new(
            1,
            64 * 1024,
            64,
            Duration::from_secs(1),
        ))
        .unwrap();
        let admission = UpgradeAdmissionPlan::from_checked_parts(
            PlanBinding::from_bytes([3; 32]),
            UpgradePolicy::WebSocket,
            None,
            Duration::from_secs(30),
        )
        .unwrap();
        let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission,
                ForwardingCancellation::new(),
                |handshake| async move {
                    let plan = UpgradeEntryPlan::new_for_test(
                        UpgradeTerminalControl::new(|_| async {}),
                        |_| {
                            std::future::pending::<Result<UpgradeRelayPair, UpgradeTerminalCause>>()
                        },
                    );
                    committed_tx.send(handshake.commit(plan).unwrap()).unwrap();
                },
            )
            .unwrap();
        let committed = committed_rx.await.unwrap();

        let (handoff_tx, handoff_rx) = mpsc::channel(1);
        handoff_tx
            .send(ConnectionHandoff::Upgrade(committed.clone()))
            .await
            .unwrap();
        drop(handoff_tx);
        let (connection_done_tx, connection_done_rx) = tokio::sync::oneshot::channel();
        let mut connection_done_tx = Some(connection_done_tx);
        let connection = async move {
            let _ = connection_done_rx.await;
            Ok::<(), hyper::Error>(())
        };
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(true);
        let (_, task_set) = H2StreamExecutor::new();
        let end = tokio::time::timeout(
            Duration::from_secs(2),
            HttpConnectionDriver::new(Box::pin(connection), handoff_rx, move |_| {
                if let Some(done) = connection_done_tx.take() {
                    let _ = done.send(());
                }
            })
            .run(
                ConnectionShutdown::test(shutdown_rx),
                None,
                Arc::new(ConnectionClose::default()),
                task_set,
            ),
        )
        .await
        .expect("preloaded upgrade handoff remained active after shutdown");

        assert_eq!(end, ConnectionEnd::Shutdown);
        assert_eq!(
            committed.terminal_cause(),
            Some(UpgradeTerminalCause::Shutdown)
        );
        committed.wait_closed().await.unwrap();
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn same_poll_internal_failure_overrides_successful_connection_completion() {
        let close = Arc::new(ConnectionClose::default());
        let close_from_connection = Arc::clone(&close);
        let connection = std::future::poll_fn(move |_| {
            close_from_connection.fail();
            Poll::Ready(Ok::<(), hyper::Error>(()))
        });
        let (handoff_tx, handoff_rx) = mpsc::channel(1);
        drop(handoff_tx);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (_, task_set) = H2StreamExecutor::new();

        let end = HttpConnectionDriver::new(Box::pin(connection), handoff_rx, |_| {})
            .run(ConnectionShutdown::test(shutdown_rx), None, close, task_set)
            .await;

        assert_eq!(end, ConnectionEnd::InternalFailure);
    }

    #[cfg(unix)]
    struct TlsTestDirectory(PathBuf);

    #[cfg(unix)]
    impl TlsTestDirectory {
        fn new() -> Self {
            let sequence = NEXT_TLS_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-runtime-http-serving-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn root(&self) -> PrivateStorageRoot {
            PrivateStorageRoot::open_or_create(&self.0).unwrap()
        }

        fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    #[cfg(unix)]
    impl Drop for TlsTestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[derive(Debug)]
    struct OriginInsecureServerVerifier {
        algorithms: WebPkiSupportedAlgorithms,
    }

    #[cfg(unix)]
    impl ServerCertVerifier for OriginInsecureServerVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            verify_tls12_signature(message, certificate, signature, &self.algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            verify_tls13_signature(message, certificate, signature, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }

    struct ListenerDeliveryRecorder(
        Arc<std::sync::Mutex<Vec<crate::ForwardingDeliveryCompletion>>>,
    );

    impl crate::ForwardingObservation for ListenerDeliveryRecorder {
        fn request_head_preparation_failed(&mut self) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn request_head(
            &mut self,
            _: crate::ObservationRecord,
            _: &crate::ForwardingRequestHead,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn request_body(
            &mut self,
            _: crate::ObservationRecord,
            _: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn request_trailers(
            &mut self,
            _: crate::ObservationRecord,
            _: usize,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn request_source_complete(&mut self, _: crate::ForwardingSourceCompletion) {}
        fn local_response(
            &mut self,
            _: &crate::ForwardingLocalResponse,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn response_head(
            &mut self,
            _: crate::ObservationRecord,
            _: &crate::ForwardingResponseHead,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn response_body(
            &mut self,
            _: crate::ObservationRecord,
            _: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn response_trailers(
            &mut self,
            _: crate::ObservationRecord,
            _: &[http_access_types::HeaderField],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn response_source_complete(&mut self, _: crate::ForwardingSourceCompletion) {}
        fn delivery_complete(&mut self, completion: crate::ForwardingDeliveryCompletion) {
            self.0.lock().unwrap().push(completion);
        }
    }

    #[tokio::test]
    async fn listener_failure_and_service_replacement_report_the_published_local_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (error, replace) in [
            (ForwardingError::Network, false),
            (
                ForwardingError::Timeout {
                    cause: crate::HttpTerminalCause::ResponseHeadTimeout,
                    deadline_millis: None,
                },
                false,
            ),
            (ForwardingError::Network, true),
        ] {
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let observation = crate::forwarding_resources::SharedForwardingObservation::new(
                Box::new(ListenerDeliveryRecorder(Arc::clone(&events))),
            );
            observation.begin_listener_response();
            observation.request_head_preparation_failed();
            let selection = ListenerResponseSelection {
                observation: observation.clone(),
                clock: Arc::new(TestClock),
            };
            let mut handled = HandledResponse::forwarding_failure(error, HttpVersion::Http11);
            selection.retain_local(&mut handled);
            handled.forwarding = Some(selection);
            if replace {
                handled = replace_with_failure_retaining_body(
                    handled,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HttpVersion::Http11,
                );
            }
            let expected_status = handled.response.status().as_u16();
            assert!(events.lock().unwrap().is_empty());
            handled
                .forwarding
                .take()
                .unwrap()
                .observation
                .publish_listener_response();
            drop(observation);
            let response = Arc::new(std::sync::Mutex::new(Some(handled.response)));
            let service = hyper::service::service_fn(move |_request| {
                let response = Arc::clone(&response);
                async move {
                    Ok::<_, std::convert::Infallible>(response.lock().unwrap().take().unwrap())
                }
            });
            let (mut client, server) = tokio::io::duplex(8192);
            let serving = tokio::spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                    .await
            });
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut wire = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut wire))
                .await
                .unwrap()
                .unwrap();
            serving.await.unwrap().unwrap();
            assert!(wire.starts_with(format!("HTTP/1.1 {expected_status} ").as_bytes()));
            tokio::time::timeout(Duration::from_secs(1), async {
                while events.lock().unwrap().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                *events.lock().unwrap(),
                [crate::ForwardingDeliveryCompletion::local(
                    crate::ForwardingDeliveryOutcome::Delivered
                )]
            );
        }
    }

    struct TestClock;

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            1
        }

        fn unix_millis(&self) -> u64 {
            1
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    fn bounds() -> BodyBounds {
        BodyBounds::new(1_024, 1_024, 512, 0, 0, 100).unwrap()
    }

    #[cfg(unix)]
    fn origin_bounds() -> BodyBounds {
        BodyBounds::new(1_024, 1_024, 512, 2, 128, 100).unwrap()
    }

    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn cancelled_local_conversion_returns_the_runtime_final_owner() {
        let drops = Arc::new(AtomicUsize::new(0));
        let retirement = ForwardingCancellation::new();
        let lifetime = HttpIdentityLifetime::from_retirement_for_test(Arc::new(retirement.clone()));
        retirement.cancel();
        let response = RuntimeResponse::new(
            503,
            Vec::new(),
            RuntimeBody::from_chunks(
                Vec::new(),
                bounds(),
                Arc::new(TestClock),
                crate::test_body_budget(4_096).unwrap(),
                101,
            )
            .unwrap(),
            crate::LocalResponsePolicy {
                body_bounds: bounds(),
                max_header_count: 8,
                max_header_bytes: 1_024,
                request_brand: Arc::new(()),
            },
        )
        .unwrap()
        .with_final_owner(DropCounter(Arc::clone(&drops)));

        let failure = local_response_with_identity(
            response,
            &HttpMethod::new("GET").unwrap(),
            HttpVersion::Http11,
            lifetime,
            None,
            None,
        )
        .await;
        let Err(IdentityLocalResponseFailure::Cancelled(owner)) = failure else {
            panic!("cancelled identity must retain the local response owner");
        };
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(owner);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    struct LocalFactory {
        calls: Arc<AtomicUsize>,
        close_connection: bool,
    }

    struct PrePolicyRejectionFactory {
        prepare_calls: AtomicUsize,
        rejections:
            std::sync::Mutex<Vec<(SharedPrePolicyRejectionContext, SharedPrePolicyRejection)>>,
    }

    impl StandaloneRequestFactory for PrePolicyRejectionFactory {
        fn pre_policy_request_rejected(
            &self,
            context: SharedPrePolicyRejectionContext,
            rejection: SharedPrePolicyRejection,
        ) {
            self.rejections.lock().unwrap().push((context, rejection));
        }

        fn prepare(
            &self,
            _ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.prepare_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Err(RuntimeError::RequestRejected)))
        }
    }

    #[cfg(unix)]
    struct HeaderLimitFactory {
        calls: Arc<AtomicUsize>,
    }

    struct DeniedUpgradeFactory {
        calls: Arc<AtomicUsize>,
    }

    #[cfg(unix)]
    type RequestProcessingTestBuilder =
        Arc<dyn Fn(&RuntimeRequest) -> crate::StreamRequestProcessing + Send + Sync>;

    #[cfg(unix)]
    #[derive(Clone, Default)]
    struct ForwardTestOptions {
        lifecycle: Option<Arc<dyn crate::TerminalLifecycleObserver>>,
        peer_eof: Option<mpsc::UnboundedSender<crate::Http1PeerEofPhase>>,
        observation: Option<Arc<std::sync::Mutex<ForwardTestRecords>>>,
        prelinked_identity: bool,
        allow_upgrade_denial: bool,
        clock: Option<Arc<dyn Clock>>,
        after_forward: Option<Arc<dyn Fn() + Send + Sync>>,
        response_processing:
            Option<Arc<dyn Fn() -> crate::ForwardingResponseProcessing + Send + Sync>>,
        source_head: Option<Arc<dyn Fn() + Send + Sync>>,
        local_selected: Option<Arc<dyn Fn() + Send + Sync>>,
        origin_protocol: Option<HttpProtocol>,
        request_processing: Option<RequestProcessingTestBuilder>,
    }

    #[cfg(unix)]
    #[derive(Default)]
    struct ForwardTestRecords {
        observer_dropped: bool,
        request: Vec<crate::ObservationRecord>,
        request_complete: Vec<crate::ForwardingSourceCompletion>,
        response: Vec<crate::SourceAttemptId>,
        response_complete: Vec<crate::ForwardingSourceCompletion>,
        local: Vec<u16>,
        delivery: Vec<crate::ForwardingDeliveryCompletion>,
    }

    #[cfg(unix)]
    struct ForwardTestObservation(ForwardTestOptions);

    #[cfg(unix)]
    impl Drop for ForwardTestObservation {
        fn drop(&mut self) {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .observer_dropped = true;
        }
    }

    #[cfg(unix)]
    impl crate::ForwardingObservation for ForwardTestObservation {
        fn request_head_preparation_failed(&mut self) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn request_head(
            &mut self,
            record: crate::ObservationRecord,
            _: &crate::ForwardingRequestHead,
        ) -> crate::ObservationDelivery {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .request
                .push(record);
            crate::ObservationDelivery::Accepted
        }
        fn request_body(
            &mut self,
            record: crate::ObservationRecord,
            _: &[u8],
        ) -> crate::ObservationDelivery {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .request
                .push(record);
            crate::ObservationDelivery::Accepted
        }
        fn request_trailers(
            &mut self,
            record: crate::ObservationRecord,
            _: usize,
        ) -> crate::ObservationDelivery {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .request
                .push(record);
            crate::ObservationDelivery::Accepted
        }
        fn request_source_complete(&mut self, completion: crate::ForwardingSourceCompletion) {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .request_complete
                .push(completion);
        }
        fn local_response(
            &mut self,
            response: &crate::ForwardingLocalResponse,
        ) -> crate::ObservationDelivery {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .local
                .push(response.status());
            if let Some(callback) = self.0.local_selected.as_ref() {
                callback();
            }
            crate::ObservationDelivery::Accepted
        }
        fn response_head(
            &mut self,
            record: crate::ObservationRecord,
            _: &crate::ForwardingResponseHead,
        ) -> crate::ObservationDelivery {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .response
                .push(record.source_attempt_id());
            if let Some(callback) = self.0.source_head.as_ref() {
                callback();
            }
            crate::ObservationDelivery::Accepted
        }
        fn response_body(
            &mut self,
            _: crate::ObservationRecord,
            _: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn response_trailers(
            &mut self,
            _: crate::ObservationRecord,
            _: &[http_access_types::HeaderField],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }
        fn response_source_complete(&mut self, completion: crate::ForwardingSourceCompletion) {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .response_complete
                .push(completion);
        }
        fn delivery_complete(&mut self, completion: crate::ForwardingDeliveryCompletion) {
            self.0
                .observation
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .delivery
                .push(completion);
        }
    }

    #[cfg(unix)]
    struct TestForwardFactory {
        snapshot: SnapshotLease,
        network: Arc<ForwardingNetworkGuard>,
        executor: Arc<ForwardingExecutor>,
        route: Route,
        upgrade: UpgradePolicy,
        options: ForwardTestOptions,
    }

    #[cfg(unix)]
    struct TestForwardContext {
        snapshot: SnapshotLease,
        executor: Arc<ForwardingExecutor>,
        resolved: std::sync::Mutex<Option<crate::ResolvedForwardingTarget>>,
        cancellation: ForwardingCancellation,
        route: Route,
        upgrade: UpgradePolicy,
        options: ForwardTestOptions,
        request_processing: std::sync::Mutex<Option<crate::StreamRequestProcessing>>,
    }

    #[cfg(unix)]
    struct TestForwardingTerminal;

    #[cfg(unix)]
    impl ForwardingTerminal for TestForwardingTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {}
    }

    struct ClosingLocalFactory {
        calls: Arc<AtomicUsize>,
    }

    struct H2ConcurrentLocalFactory {
        calls: Arc<AtomicUsize>,
        prepared: Arc<tokio::sync::Barrier>,
        expected_execution_context: ExecutionContext,
    }

    #[cfg(unix)]
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct OriginRequestObservation {
        url: String,
        identity: IdentityContext,
        execution_context: Option<ExecutionContext>,
        body: Vec<u8>,
        trailers: Vec<(String, Vec<u8>)>,
        upgrade: bool,
    }

    #[cfg(unix)]
    struct OriginIntegrationFactory {
        observations: Arc<std::sync::Mutex<Vec<OriginRequestObservation>>>,
        prepared: Option<Arc<tokio::sync::Barrier>>,
    }

    #[cfg(unix)]
    struct OriginIntegrationContext {
        observations: Arc<std::sync::Mutex<Vec<OriginRequestObservation>>>,
    }

    struct ConnectLocalFactory {
        calls: Arc<AtomicUsize>,
        empty_success: bool,
        close_connection: bool,
        captured_identities: Option<Arc<std::sync::Mutex<Vec<IdentityContext>>>>,
        execution_barrier: Option<Arc<tokio::sync::Barrier>>,
    }

    struct ConnectForwardFactory {
        calls: Arc<AtomicUsize>,
        preparation_attempts: Arc<AtomicUsize>,
    }

    struct PreparationErrorFactory {
        error: RuntimeError,
    }

    impl StandaloneRequestFactory for PreparationErrorFactory {
        fn prepare(
            &self,
            _ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            Box::pin(std::future::ready(Err(self.error)))
        }
    }

    impl StandaloneRequestFactory for ConnectLocalFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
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
                let peer = projection.client();
                assert_eq!(facts.method().as_str(), "CONNECT");
                assert_eq!(facts.url().as_str(), "https://example.test/");
                assert_eq!(facts.body().framing(), BodyFraming::None);
                assert!(
                    private_fields
                        .iter()
                        .all(|field| field.name().as_str() != HTTP_IDENTITY_TOKEN_HEADER
                            && field.name().as_str() != "proxy-authorization")
                );
                if let Some(captured) = &self.captured_identities {
                    captured.lock().unwrap().push(identity.as_ref().clone());
                }
                assert!(private_fields.iter().any(|field| {
                    field.name().as_str() == "host"
                        && field.value().as_bytes() == b"example.test:443"
                }));
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    ConnectLocalContext {
                        clock: Arc::new(TestClock),
                        empty_success: self.empty_success,
                        close_connection: self.close_connection,
                        execution_barrier: self.execution_barrier.clone(),
                    },
                ))
            })
        }
    }

    impl StandaloneRequestFactory for ConnectForwardFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let preparation_attempts = Arc::clone(&self.preparation_attempts);
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                let peer = projection.client();
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    ConnectForwardContext {
                        preparation_attempts,
                    },
                ))
            })
        }
    }

    struct ConnectForwardContext {
        preparation_attempts: Arc<AtomicUsize>,
    }

    impl DecisionProvider for ConnectForwardContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            let plan = standalone_plan(&request);
            Box::pin(std::future::ready(ProviderOutcome::Forward {
                plan,
                request,
            }))
        }
    }

    impl StandaloneDispatch for ConnectForwardContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async move { panic!("valid forwarding probe failed closed: {error:?}") })
        }

        fn respond(&self, _response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("forwarding probe selected a local response") })
        }

        fn synthesize(&self, _response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("forwarding probe selected a synthetic response") })
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            let forwarding =
                StandaloneForwarding::rejection_probe(Arc::clone(&self.preparation_attempts));
            Box::pin(std::future::ready(StandaloneTerminal::Forward(Box::new(
                forwarding,
            ))))
        }
    }

    fn standalone_plan(request: &RuntimeRequest) -> crate::StandalonePlan {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let limits = BodyLimits::new(1_024, 1_024, 1, 1, 512, 0, 0).unwrap();
        let origin = request.facts().url().clone();
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding: request.binding().unwrap(),
            origin: origin.clone(),
            origin_protocol: HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                origin.authority().host().clone(),
                http_access_types::TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(100, 100, 100, 100).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 100, RedirectPolicy::ReturnToCaller).unwrap(),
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
            credential_mutations: Vec::new(),
        })
        .unwrap();
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![crate::tls_trust::test_system_registration(generation)],
            resource_limits: RuntimeResourceLimits::new(
                1_024 * 1_024,
                1_024 * 1_024,
                1_024 * 1_024,
            )
            .unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        StandaloneTrusted::validate(plan, request, &snapshot).unwrap()
    }

    #[cfg(unix)]
    fn standalone_forward_plan(
        request: &RuntimeRequest,
        snapshot: &SnapshotLease,
        route: Route,
        upgrade: UpgradePolicy,
        origin_protocol: HttpProtocol,
    ) -> crate::StandalonePlan {
        let limits = BodyLimits::new(1_024, 1_024, 1, 1, 512, 0, 0).unwrap();
        let origin = request.facts().url().clone();
        let origin_security = match origin.scheme() {
            http_access_types::HttpScheme::Http => TransportSecurity::Cleartext,
            http_access_types::HttpScheme::Https => {
                TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                    origin.authority().host().clone(),
                    TlsTrust::Insecure,
                ))
            }
        };
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: snapshot.identity().clone(),
            request_binding: request.binding().unwrap(),
            origin,
            origin_protocol,
            route,
            origin_security,
            managed_network_policy: None,
            timeouts: StageTimeouts::new(100, 100, 100, 100).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 100, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade,
            provenance: DecisionProvenance::new(
                snapshot.generation(),
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 1),
                None,
            ),
            credential_mutations: Vec::new(),
        })
        .unwrap();
        StandaloneTrusted::validate(plan, request, snapshot).unwrap()
    }

    #[cfg(unix)]
    fn upgrade_forward_factory() -> Arc<dyn StandaloneRequestFactory> {
        upgrade_forward_factory_for_route(Route::direct_origin())
    }

    #[cfg(unix)]
    fn upgrade_forward_factory_for_route(route: Route) -> Arc<dyn StandaloneRequestFactory> {
        let network = Arc::new(ForwardingNetworkGuard::system(
            ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap(),
        ));
        upgrade_forward_factory_with_network(route, network)
    }

    #[cfg(unix)]
    fn upgrade_forward_factory_with_network(
        route: Route,
        network: Arc<ForwardingNetworkGuard>,
    ) -> Arc<dyn StandaloneRequestFactory> {
        test_forward_factory_with_network(route, UpgradePolicy::WebSocket, network)
    }

    #[cfg(unix)]
    fn test_forward_factory_with_network(
        route: Route,
        upgrade: UpgradePolicy,
        network: Arc<ForwardingNetworkGuard>,
    ) -> Arc<dyn StandaloneRequestFactory> {
        test_forward_factory_with_options(route, upgrade, network, ForwardTestOptions::default())
    }

    #[cfg(unix)]
    fn test_forward_factory_with_options(
        route: Route,
        upgrade: UpgradePolicy,
        network: Arc<ForwardingNetworkGuard>,
        options: ForwardTestOptions,
    ) -> Arc<dyn StandaloneRequestFactory> {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![crate::tls_trust::test_insecure_registration(generation)],
            resource_limits: RuntimeResourceLimits::new(
                1_024 * 1_024,
                1_024 * 1_024,
                1_024 * 1_024,
            )
            .unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let allowed_routes = AllowedForwardingRoutes::new(
            identity,
            route.clone(),
            http_access_types::AllowedForwardingRouteSet::new(Vec::new(), Vec::new()),
        )
        .unwrap();
        let executor = Arc::new(
            ForwardingExecutor::activate(
                Arc::clone(&network),
                HttpProtocolSet::new(vec![options.origin_protocol.unwrap_or(HttpProtocol::Http1)])
                    .unwrap(),
                TlsTrust::Insecure,
                allowed_routes,
                None,
                None,
                &snapshot,
                &ForwardingCancellation::new(),
            )
            .unwrap(),
        );
        Arc::new(TestForwardFactory {
            snapshot,
            network,
            executor,
            route,
            upgrade,
            options,
        })
    }

    struct ConnectLocalContext {
        clock: Arc<TestClock>,
        empty_success: bool,
        close_connection: bool,
        execution_barrier: Option<Arc<tokio::sync::Barrier>>,
    }

    impl DecisionProvider for ConnectLocalContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            let policy = request.local_response_policy(bounds(), 8, 1_024).unwrap();
            let chunks = if self.empty_success {
                Vec::new()
            } else {
                vec![b"not-empty".to_vec()]
            };
            let body = RuntimeBody::from_chunks(
                chunks,
                bounds(),
                self.clock.clone(),
                crate::test_body_budget(4_096).unwrap(),
                101,
            )
            .unwrap();
            let execution_barrier = self.execution_barrier.clone();
            Box::pin(async move {
                if let Some(execution_barrier) = execution_barrier {
                    execution_barrier.wait().await;
                    std::future::pending::<()>().await;
                }
                ProviderOutcome::Respond(
                    RuntimeResponse::new(200, Vec::new(), body, policy)
                        .unwrap()
                        .with_resource_admission_request(
                            crate::SharedResourceAdmissionRequestContext::new(
                                "connect-test",
                                EffectivePolicy::Default,
                            )
                            .unwrap(),
                        ),
                )
            })
        }
    }

    impl StandaloneDispatch for ConnectLocalContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, _error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("valid CONNECT request must not fail closed") })
        }

        fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            let close_connection = self.close_connection;
            Box::pin(std::future::ready(StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection,
            }))
        }

        fn synthesize(&self, response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(synthetic_terminal(response)))
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("CONNECT authorization must be a local response") })
        }
    }

    async fn connect_dispatch_for_test(
        factory: Arc<dyn StandaloneRequestFactory>,
        authority: ConnectionAuthority,
        listener_connect_denied: bool,
        request: Request<TestBody>,
    ) -> HandledResponse {
        connect_dispatch_for_mode_test(
            factory,
            authority,
            ListenerMode::ExplicitHttp,
            listener_connect_denied,
            request,
        )
        .await
    }

    async fn connect_dispatch_for_mode_test(
        factory: Arc<dyn StandaloneRequestFactory>,
        authority: ConnectionAuthority,
        listener_mode: ListenerMode,
        listener_connect_denied: bool,
        request: Request<TestBody>,
    ) -> HandledResponse {
        let protocol = if request.version() == Version::HTTP_2 {
            HttpProtocol::Http2
        } else {
            HttpProtocol::Http1
        };
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let protocols = http_access_types::HttpProtocolSet::new(vec![protocol]).unwrap();
        let identity = ListenerIdentityContract::disabled();
        let limits = crate::ListenerLimits::new(1, 1, Duration::from_secs(1)).unwrap();
        let config = match listener_mode {
            ListenerMode::ExplicitHttp => ListenerConfig::explicit_http(
                protocols,
                if protocol == HttpProtocol::Http1 {
                    Http1ConnectPolicy::Mitm
                } else {
                    Http1ConnectPolicy::Deny
                },
                identity,
                limits,
            ),
            ListenerMode::OriginHttp => {
                ListenerConfig::origin_http(protocols, identity, None, limits)
            }
            _ => panic!("CONNECT dispatch test helper received an unsupported listener mode"),
        }
        .unwrap();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (handoff_tx, _handoff_rx) = mpsc::channel(1);
        let mut validation_ticket = None;
        let handled = dispatch_connect_request(
            ConnectDispatch {
                services: SharedHttpServices {
                    http_bearer_admission: disabled_http_bearer_admission(),
                    factory,
                    upgrade_runtime: Arc::clone(&upgrade_runtime),
                    connect_mitm_tls: None,
                },
                authority: Arc::new(authority),
                projection: local_projection(),
                identity: BoundIdentity::from_context_for_test(Arc::new(
                    access_identity::IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_connect_denied,
                config,
                shutdown: ConnectionShutdown::test(shutdown_rx),
                handoff_tx,
                identity_deadline: None,
                authentication_permits: Some(Arc::new(ConnectionAuthenticationAdmission {
                    permits: Arc::new(tokio::sync::Semaphore::new(1)),
                    limit: 1,
                })),
                connect_tls_preparation_gate: None,
            },
            request,
            &mut validation_ticket,
        )
        .await;
        upgrade_runtime
            .shutdown_and_wait(Some(Instant::now()))
            .await;
        handled
    }

    impl StandaloneRequestFactory for LocalFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<crate::PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    denied,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    private_fields,
                ) = ingress.into_parts();
                let peer = projection.client();
                assert_eq!(facts.url().as_str(), "http://example.test/path");
                assert_eq!(
                    facts.body().framing(),
                    if facts.version() == HttpVersion::Http2 {
                        http_access_types::BodyFraming::Http2Stream
                    } else {
                        http_access_types::BodyFraming::ContentLength(0)
                    }
                );
                assert_eq!(peer, "127.0.0.1:41000".parse().unwrap());
                assert!(projection.peer_is_local());
                assert!(!denied);
                assert!(private_fields.iter().any(|field| {
                    field.name().as_str() == "host" && field.value().as_bytes() == b"example.test"
                }));
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    LocalContext {
                        clock: Arc::new(TestClock),
                        close_connection: self.close_connection,
                        status: StatusCode::OK.as_u16(),
                        response_headers: Vec::new(),
                        body_chunks: vec![b"served".to_vec()],
                    },
                ))
            })
        }
    }

    #[cfg(unix)]
    impl StandaloneRequestFactory for HeaderLimitFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                let peer = projection.client();
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    LocalContext {
                        clock: Arc::new(TestClock),
                        close_connection: false,
                        status: StatusCode::OK.as_u16(),
                        response_headers: Vec::new(),
                        body_chunks: vec![b"served".to_vec()],
                    },
                ))
            })
        }
    }

    impl StandaloneRequestFactory for DeniedUpgradeFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                let peer = projection.client();
                assert_eq!(facts.method().as_str(), "GET");
                assert_eq!(facts.url().as_str(), "http://example.test/socket");
                assert_eq!(facts.body().framing(), BodyFraming::None);
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    LocalContext {
                        clock: Arc::new(TestClock),
                        close_connection: false,
                        status: StatusCode::FORBIDDEN.as_u16(),
                        response_headers: Vec::new(),
                        body_chunks: vec![b"served".to_vec()],
                    },
                ))
            })
        }
    }

    #[cfg(unix)]
    impl StandaloneRequestFactory for TestForwardFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            let snapshot = self.snapshot.clone();
            let network = Arc::clone(&self.network);
            let executor = Arc::clone(&self.executor);
            let route = self.route.clone();
            let upgrade = self.upgrade.clone();
            let options = self.options.clone();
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
                let facts = if options.request_processing.is_some() {
                    InterceptedRequestFacts::new(
                        facts.ingress_mode(),
                        facts.version(),
                        facts.method().clone(),
                        facts.url().clone(),
                        private_fields,
                        facts.body(),
                        facts.upgrade().cloned(),
                    )
                    .unwrap()
                } else {
                    facts
                };
                let peer = projection.client();
                assert!(matches!(facts.method().as_str(), "GET" | "HEAD" | "POST"));
                if upgrade == UpgradePolicy::WebSocket {
                    assert_eq!(
                        facts.upgrade(),
                        Some(&http_access_types::UpgradeIntent::WebSocket)
                    );
                } else if !options.allow_upgrade_denial {
                    assert!(facts.upgrade().is_none());
                }
                let body = body.into_runtime_body(
                    bounds(),
                    options.clock.clone().unwrap_or_else(|| Arc::new(TestClock)),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                let request_processing = options
                    .request_processing
                    .as_ref()
                    .map(|build| build(&request));
                let origin_protocol = options.origin_protocol.unwrap_or(HttpProtocol::Http1);
                let cancellation = ForwardingCancellation::new();
                let preflight = network
                    .preflight(
                        facts.url(),
                        if facts.version() == HttpVersion::Http2 {
                            HttpProtocol::Http2
                        } else {
                            HttpProtocol::Http1
                        },
                        origin_protocol,
                        &route,
                    )
                    .unwrap();
                let prepared = preflight
                    .bind_for_request(&request, origin_protocol, &route, &network)
                    .unwrap();
                let resolved = network.resolve(prepared, &cancellation).await.unwrap();
                Ok(PreparedStandaloneRequest::new(
                    request,
                    TestForwardContext {
                        snapshot,
                        executor,
                        resolved: std::sync::Mutex::new(Some(resolved)),
                        cancellation,
                        route,
                        upgrade,
                        options,
                        request_processing: std::sync::Mutex::new(request_processing),
                    },
                ))
            })
        }
    }

    #[cfg(unix)]
    impl DecisionProvider for TestForwardContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            let plan = standalone_forward_plan(
                &request,
                &self.snapshot,
                self.route.clone(),
                self.upgrade.clone(),
                self.options.origin_protocol.unwrap_or(HttpProtocol::Http1),
            );
            Box::pin(std::future::ready(ProviderOutcome::Forward {
                plan,
                request,
            }))
        }
    }

    #[cfg(unix)]
    impl StandaloneDispatch for TestForwardContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async move { panic!("valid forwarding fixture failed closed: {error:?}") })
        }

        fn respond(&self, _response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("forwarding fixture selected a local response") })
        }

        fn synthesize(&self, _response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("forwarding fixture selected a synthetic response") })
        }

        fn forward(&self, exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            let plan = exchange.plan();
            let mut terminal = ForwardingTerminalOwner::new(TestForwardingTerminal);
            if let Some(observer) = &self.options.lifecycle {
                terminal = terminal.with_lifecycle(crate::HttpTerminalLifecycle::new(
                    Arc::new(TestClock),
                    Arc::clone(observer),
                ));
            }
            let mut resources = ForwardingResources::new(
                ForwardingAdmission::new(plan, Arc::new(crate::TestBodyStorageAccounting), ()),
                ForwardingRetention::new(plan, ()),
                self.cancellation.clone(),
                terminal,
            );
            if self.options.observation.is_some() {
                resources =
                    resources.with_observation(ForwardTestObservation(self.options.clone()));
            }
            if self.options.prelinked_identity {
                resources
                    .link_identity_lifetime(HttpIdentityLifetime::unbounded())
                    .unwrap();
            }
            let admission = (self.upgrade == UpgradePolicy::WebSocket).then(|| {
                UpgradeAdmissionPlan::from_checked_parts(
                    plan.binding(),
                    UpgradePolicy::WebSocket,
                    None,
                    Duration::from_secs(30),
                )
                .unwrap()
            });
            let forwarding = StandaloneForwarding::new(
                Arc::clone(&self.executor),
                exchange,
                self.resolved
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("forwarding fixture resolves once"),
                resources,
                (),
                admission,
                None,
            )
            .unwrap()
            .with_optional_request_stream_processing(self.request_processing.lock().unwrap().take())
            .unwrap()
            .with_optional_response_processing(
                self.options
                    .response_processing
                    .as_ref()
                    .map(|build| build()),
            )
            .unwrap();
            let forwarding = if let Some(events) = self.options.peer_eof.clone() {
                forwarding.with_http1_peer_eof_observer(move |phase| {
                    events.send(phase).unwrap();
                })
            } else {
                forwarding
            };
            if let Some(callback) = self.options.after_forward.as_ref() {
                callback();
            }
            Box::pin(std::future::ready(StandaloneTerminal::Forward(Box::new(
                forwarding,
            ))))
        }
    }

    impl StandaloneRequestFactory for ClosingLocalFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                let peer = projection.client();
                let exact_empty = facts.url().as_str() == "http://example.test/empty";
                assert!(exact_empty || facts.url().as_str() == "http://example.test/head");
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    LocalContext {
                        clock: Arc::new(TestClock),
                        close_connection: true,
                        status: if exact_empty {
                            StatusCode::NO_CONTENT.as_u16()
                        } else {
                            StatusCode::OK.as_u16()
                        },
                        response_headers: Vec::new(),
                        body_chunks: if exact_empty {
                            Vec::new()
                        } else {
                            vec![b"suppressed".to_vec()]
                        },
                    },
                ))
            })
        }
    }

    impl StandaloneRequestFactory for H2ConcurrentLocalFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let prepared = Arc::clone(&self.prepared);
            let expected_execution_context = self.expected_execution_context.clone();
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                assert_eq!(
                    execution_context.as_ref(),
                    Some(&expected_execution_context)
                );
                let peer = projection.client();
                let close_connection = facts.url().as_str() == "http://example.test/close";
                let unavailable = facts.url().as_str() == "http://example.test/unavailable";
                assert!(
                    close_connection
                        || unavailable
                        || facts.url().as_str() == "http://example.test/sibling"
                );
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                prepared.wait().await;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    LocalContext {
                        clock: Arc::new(TestClock),
                        close_connection,
                        status: if unavailable {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::OK
                        }
                        .as_u16(),
                        response_headers: Vec::new(),
                        body_chunks: vec![if unavailable {
                            b"unavailable".to_vec()
                        } else {
                            b"served".to_vec()
                        }],
                    },
                ))
            })
        }
    }

    #[cfg(unix)]
    impl StandaloneRequestFactory for OriginIntegrationFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            let observations = Arc::clone(&self.observations);
            let prepared = self.prepared.clone();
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
                    facts
                        .headers()
                        .iter()
                        .all(|field| field.name().as_str() != "authorization")
                );
                assert!(
                    private_fields
                        .iter()
                        .all(|field| field.name().as_str() != "authorization")
                );
                let body = body.into_runtime_body(
                    origin_bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let peer = projection.client();
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                if let Some(prepared) = prepared {
                    prepared.wait().await;
                }
                Ok(PreparedStandaloneRequest::new(
                    request,
                    OriginIntegrationContext { observations },
                ))
            })
        }
    }

    #[cfg(unix)]
    impl DecisionProvider for OriginIntegrationContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            mut request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            Box::pin(async move {
                let mut body = Vec::new();
                while let Some(chunk) =
                    std::future::poll_fn(|context| request.poll_body_chunk(context))
                        .await
                        .expect("origin fixture request body remains valid")
                {
                    body.extend_from_slice(chunk.as_bytes());
                }
                let trailers = std::future::poll_fn(|context| request.poll_trailers(context))
                    .await
                    .expect("origin fixture trailers remain valid")
                    .map(|trailers| {
                        trailers
                            .iter()
                            .map(|field| (field.name().to_owned(), field.value().to_vec()))
                            .collect()
                    })
                    .unwrap_or_default();
                let status = if request.facts().url().path() == "/denied" {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::OK
                };
                self.observations
                    .lock()
                    .unwrap()
                    .push(OriginRequestObservation {
                        url: request.facts().url().as_str().to_owned(),
                        identity: request.identity().clone(),
                        execution_context: request.execution_context().cloned(),
                        body,
                        trailers,
                        upgrade: request.facts().upgrade().is_some(),
                    });
                let policy = request
                    .local_response_policy(origin_bounds(), 8, 1_024)
                    .unwrap();
                let chunks = if status == StatusCode::FORBIDDEN {
                    vec![b"denied".to_vec()]
                } else {
                    vec![b"stream-".to_vec(), b"body".to_vec()]
                };
                let body = RuntimeBody::from_chunks(
                    chunks,
                    origin_bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    101,
                )
                .unwrap();
                ProviderOutcome::Respond(
                    RuntimeResponse::new(status.as_u16(), Vec::new(), body, policy).unwrap(),
                )
            })
        }
    }

    #[cfg(unix)]
    impl StandaloneDispatch for OriginIntegrationContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async move { panic!("origin fixture failed closed: {error:?}") })
        }

        fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: false,
            }))
        }

        fn synthesize(&self, response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(synthetic_terminal(response)))
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("origin fixture must not forward") })
        }
    }

    struct LocalContext {
        clock: Arc<TestClock>,
        close_connection: bool,
        status: u16,
        response_headers: Vec<http_access_types::HeaderField>,
        body_chunks: Vec<Vec<u8>>,
    }

    impl DecisionProvider for LocalContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            let policy = request.local_response_policy(bounds(), 8, 1_024).unwrap();
            let body = RuntimeBody::from_chunks(
                self.body_chunks.clone(),
                bounds(),
                self.clock.clone(),
                crate::test_body_budget(4_096).unwrap(),
                101,
            )
            .unwrap();
            Box::pin(std::future::ready(ProviderOutcome::Respond(
                RuntimeResponse::new(self.status, self.response_headers.clone(), body, policy)
                    .unwrap(),
            )))
        }
    }

    impl StandaloneDispatch for LocalContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, _error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("valid local request must not fail closed") })
        }

        fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            let close_connection = self.close_connection;
            Box::pin(std::future::ready(StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection,
            }))
        }

        fn synthesize(&self, response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(synthetic_terminal(response)))
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("local request must not forward") })
        }
    }

    #[cfg(unix)]
    struct TunnelFactory {
        calls: Arc<AtomicUsize>,
        panic_inner: bool,
        inner_barrier: Option<Arc<tokio::sync::Barrier>>,
        expected_execution_context: Option<ExecutionContext>,
    }

    #[cfg(unix)]
    struct H2PanicFactory;

    #[cfg(unix)]
    impl StandaloneRequestFactory for H2PanicFactory {
        fn prepare(
            &self,
            _ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            Box::pin(async { panic!("injected H2 request panic") })
        }
    }

    #[cfg(unix)]
    impl StandaloneRequestFactory for TunnelFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                assert_eq!(
                    execution_context.as_ref(),
                    self.expected_execution_context.as_ref()
                );
                let peer = projection.client();
                let is_connect = facts.method().as_str() == "CONNECT";
                assert!(
                    is_connect || !self.panic_inner,
                    "injected recursive handler panic"
                );
                if !is_connect && let Some(barrier) = &self.inner_barrier {
                    barrier.wait().await;
                    std::future::pending::<()>().await;
                }
                if is_connect {
                    assert_eq!(facts.url().as_str(), "https://example.test/");
                } else {
                    assert_eq!(facts.method().as_str(), "GET");
                    assert_eq!(facts.url().as_str(), "https://example.test/inside");
                }
                let body = body.into_runtime_body(
                    bounds(),
                    Arc::new(TestClock),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let request = RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    TunnelContext { is_connect },
                ))
            })
        }
    }

    #[cfg(unix)]
    struct TunnelContext {
        is_connect: bool,
    }

    #[cfg(unix)]
    impl DecisionProvider for TunnelContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            let policy = request.local_response_policy(bounds(), 8, 1_024).unwrap();
            let chunks = if self.is_connect {
                Vec::new()
            } else {
                vec![b"inside".to_vec()]
            };
            let body = RuntimeBody::from_chunks(
                chunks,
                bounds(),
                Arc::new(TestClock),
                crate::test_body_budget(4_096).unwrap(),
                101,
            )
            .unwrap();
            Box::pin(std::future::ready(ProviderOutcome::Respond(
                RuntimeResponse::new(200, Vec::new(), body, policy)
                    .unwrap()
                    .with_resource_admission_request(
                        crate::SharedResourceAdmissionRequestContext::new(
                            "connect-test",
                            EffectivePolicy::Default,
                        )
                        .unwrap(),
                    ),
            )))
        }
    }

    #[cfg(unix)]
    impl StandaloneDispatch for TunnelContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, _error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("tunnel fixture request must not fail closed") })
        }

        fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: !self.is_connect,
            }))
        }

        fn synthesize(&self, response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(synthetic_terminal(response)))
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("tunnel fixture request must not forward") })
        }
    }

    #[cfg(unix)]
    fn generated_acceptor(
        directory: &TlsTestDirectory,
    ) -> (
        Arc<http_access_mitm::MitmIdentityManager>,
        Arc<MitmTlsAcceptor>,
        Vec<Vec<u8>>,
    ) {
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let authority = GeneratedCertificateAuthority::open_or_generate(directory.root(), now)
            .expect("generate HTTP serving test CA");
        let ca_chain = authority.public_ca_chain_der();
        let manager = Arc::new(
            authority
                .into_identity_manager(MitmLimits::new(4).unwrap())
                .expect("activate HTTP serving test identity manager"),
        );
        let acceptor = Arc::new(MitmTlsAcceptor::new(
            Arc::clone(&manager),
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
        ));
        (manager, acceptor, ca_chain)
    }

    #[cfg(unix)]
    fn trusted_connector(ca_chain: Vec<Vec<u8>>) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        for certificate in ca_chain {
            roots.add(CertificateDer::from(certificate)).unwrap();
        }
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(config))
    }

    #[cfg(unix)]
    fn pem(label: &str, der_base64: &str) -> Vec<u8> {
        format!("-----BEGIN {label}-----\n{der_base64}\n-----END {label}-----\n").into_bytes()
    }

    #[cfg(unix)]
    fn origin_static_tls(
        directory: &TlsTestDirectory,
        protocols: HttpProtocolSet,
    ) -> Arc<StaticTlsAcceptor> {
        let certificate = directory.write(
            "origin-static-certificate.pem",
            &pem("CERTIFICATE", STATIC_CERTIFICATE_DER_BASE64),
            0o644,
        );
        let private_key = directory.write(
            "origin-static-private-key.pem",
            &pem("EC PRIVATE KEY", STATIC_PRIVATE_KEY_DER_BASE64),
            0o600,
        );
        let identity = StaticTlsIdentity::from_files(
            StaticTlsIdentityId::new("origin-listener").unwrap(),
            TrustedIdentityFiles::open(&certificate, &private_key).unwrap(),
        )
        .unwrap()
        .activate()
        .unwrap();
        Arc::new(StaticTlsAcceptor::new(identity, Vec::new(), Vec::new(), protocols).unwrap())
    }

    #[cfg(unix)]
    fn origin_tls_connector(alpn: &'static [u8]) -> TlsConnector {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(OriginInsecureServerVerifier {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        TlsConnector::from(Arc::new(config))
    }

    #[cfg(unix)]
    fn tunnel_config(timeout: Duration) -> ListenerConfig {
        ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Mitm,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, timeout).unwrap(),
        )
        .unwrap()
    }

    #[cfg(unix)]
    async fn socket_pair() -> (TcpStream, AcceptedSocket) {
        socket_pair_with_context(None).await
    }

    #[cfg(unix)]
    async fn socket_pair_with_context(
        execution_context: Option<ExecutionContext>,
    ) -> (TcpStream, AcceptedSocket) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address);
        let server = async { listener.accept().await.unwrap().0 };
        let (client, server) = tokio::join!(client, server);
        let client = client.unwrap();
        let peer = server.peer_addr().unwrap();
        (
            client,
            AcceptedSocket {
                stream: Box::new(server),
                facts: ConnectionFacts {
                    projection: StandaloneIngressProjection::from_tcp(peer, true),
                    original_destination: None,
                    identity: BoundIdentity::disabled(),
                    execution_context,
                },
            },
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn origin_http_reuses_h1_connection_across_hosts_with_configured_context_and_denial() {
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(OriginIntegrationFactory {
            observations: Arc::clone(&observations),
            prepared: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let execution_context = ExecutionContext::new("origin-listener").unwrap();
        let config = ListenerConfig::origin_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            ListenerIdentityContract::disabled(),
            Some(execution_context.clone()),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));

        client
            .write_all(b"GET /stream HTTP/1.1\r\nHost: one.example\r\n\r\n")
            .await
            .unwrap();
        let response = read_http_head(&mut client).await;
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        let mut body = [0_u8; 26];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"7\r\nstream-\r\n4\r\nbody\r\n0\r\n\r\n");

        client
            .write_all(b"GET /denied HTTP/1.1\r\nHost: two.example:8080\r\n\r\n")
            .await
            .unwrap();
        let response = read_http_head(&mut client).await;
        assert!(response.starts_with(b"HTTP/1.1 403 "));
        let mut body = [0_u8; 16];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"6\r\ndenied\r\n0\r\n\r\n");

        assert_eq!(
            *observations.lock().unwrap(),
            vec![
                OriginRequestObservation {
                    url: "http://one.example/stream".to_owned(),
                    identity: IdentityContext::Disabled,
                    execution_context: Some(execution_context.clone()),
                    body: Vec::new(),
                    trailers: Vec::new(),
                    upgrade: false,
                },
                OriginRequestObservation {
                    url: "http://two.example:8080/denied".to_owned(),
                    identity: IdentityContext::Disabled,
                    execution_context: Some(execution_context),
                    body: Vec::new(),
                    trailers: Vec::new(),
                    upgrade: false,
                },
            ]
        );

        shutdown_tx.send(true).unwrap();
        drop(client);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("origin H1 handler remained active")
                .expect("origin H1 handler panicked")
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn origin_https_h2_isolates_concurrent_authorities_identities_and_streams_trailers() {
        let first_identity =
            authenticated_test_identity_for("origin-first", ORIGIN_IDENTITY_BEARER_A).await;
        let second_identity =
            authenticated_test_identity_for("origin-second", ORIGIN_IDENTITY_BEARER_B).await;
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(OriginIntegrationFactory {
            observations: Arc::clone(&observations),
            prepared: Some(Arc::new(tokio::sync::Barrier::new(2))),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let directory = TlsTestDirectory::new();
        let protocols = HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap();
        let handler = SharedConnectionHandler::new(
            Arc::new(OriginHttpIdentityAdmission {
                first: first_identity.clone(),
                second: second_identity.clone(),
            }),
            factory,
            Arc::clone(&upgrade_runtime),
            Some(origin_static_tls(&directory, protocols.clone())),
            None,
            None,
            None,
        );
        let execution_context = ExecutionContext::new("origin-listener").unwrap();
        let config = ListenerConfig::origin_https(
            protocols,
            ListenerIdentityContract::required_authorization_bearer(),
            Some(execution_context.clone()),
            Duration::from_secs(2),
            crate::ListenerLimits::new(1, 2, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (client, socket) = socket_pair().await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        let tls = origin_tls_connector(b"h2")
            .connect(
                ServerName::try_from("ec-fixture.example.test").unwrap(),
                client,
            )
            .await
            .unwrap();
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let (mut sender, connection) = builder.handshake(TokioIo::new(tls)).await.unwrap();
        let connection_task = tokio::spawn(connection);

        let (mut first_body_tx, first_body) = TestBody::channel();
        let first_request = Request::builder()
            .method("POST")
            .uri("https://alpha.example/upload")
            .header(
                AUTHORIZATION,
                format!(
                    "Bearer {}",
                    std::str::from_utf8(ORIGIN_IDENTITY_BEARER_A).unwrap()
                ),
            )
            .body(first_body)
            .unwrap();
        let first_response = sender.send_request(first_request);
        std::future::poll_fn(|context| sender.poll_ready(context))
            .await
            .unwrap();
        let (mut second_body_tx, second_body) = TestBody::channel();
        let second_request = Request::builder()
            .method("POST")
            .uri("https://beta.example/upload")
            .header(
                AUTHORIZATION,
                format!(
                    "Bearer {}",
                    std::str::from_utf8(ORIGIN_IDENTITY_BEARER_B).unwrap()
                ),
            )
            .body(second_body)
            .unwrap();
        let second_response = sender.send_request(second_request);
        let producer = async {
            first_body_tx
                .send_data(bytes::Bytes::from_static(b"first-"))
                .await
                .unwrap();
            first_body_tx
                .send_data(bytes::Bytes::from_static(b"body"))
                .await
                .unwrap();
            let mut first_trailers = http::HeaderMap::new();
            first_trailers.insert("x-finished", HeaderValue::from_static("first"));
            first_body_tx.send_trailers(first_trailers).await.unwrap();
            second_body_tx
                .send_data(bytes::Bytes::from_static(b"second-"))
                .await
                .unwrap();
            second_body_tx
                .send_data(bytes::Bytes::from_static(b"body"))
                .await
                .unwrap();
            let mut second_trailers = http::HeaderMap::new();
            second_trailers.insert("x-finished", HeaderValue::from_static("second"));
            second_body_tx.send_trailers(second_trailers).await.unwrap();
        };
        let (first_response, second_response, ()) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(first_response, second_response, producer)
            })
            .await
            .expect("concurrent origin H2 streams did not finish");
        for response in [first_response.unwrap(), second_response.unwrap()] {
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "stream-body"
            );
        }

        let mut observations = observations.lock().unwrap().clone();
        observations.sort_by(|left, right| left.url.cmp(&right.url));
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].url, "https://alpha.example/upload");
        assert_eq!(observations[0].body, b"first-body");
        assert_eq!(
            observations[0].trailers,
            vec![("x-finished".to_owned(), b"first".to_vec())]
        );
        assert_eq!(
            observations[0].identity,
            IdentityContext::Authenticated(first_identity)
        );
        assert_eq!(
            observations[0].execution_context,
            Some(execution_context.clone())
        );
        assert_eq!(observations[1].url, "https://beta.example/upload");
        assert_eq!(observations[1].body, b"second-body");
        assert_eq!(
            observations[1].trailers,
            vec![("x-finished".to_owned(), b"second".to_vec())]
        );
        assert_eq!(
            observations[1].identity,
            IdentityContext::Authenticated(second_identity)
        );
        assert_eq!(observations[1].execution_context, Some(execution_context));

        drop(sender);
        shutdown_tx.send(true).unwrap();
        connection_task.abort();
        let _ = connection_task.await;
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("origin H2 handler remained active")
                .expect("origin H2 handler panicked")
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn origin_http_h1_upgrade_reuses_existing_admission_and_local_denial() {
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(OriginIntegrationFactory {
            observations: Arc::clone(&observations),
            prepared: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::origin_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            ListenerIdentityContract::disabled(),
            None,
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));

        client
            .write_all(
                b"GET /denied HTTP/1.1\r\nHost: socket.example\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let response = read_http_head(&mut client).await;
        assert!(response.starts_with(b"HTTP/1.1 403 "));
        assert!(!response.starts_with(b"HTTP/1.1 101 "));
        let mut body = [0_u8; 16];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"6\r\ndenied\r\n0\r\n\r\n");
        assert_eq!(
            *observations.lock().unwrap(),
            vec![OriginRequestObservation {
                url: "http://socket.example/denied".to_owned(),
                identity: IdentityContext::Disabled,
                execution_context: None,
                body: Vec::new(),
                trailers: Vec::new(),
                upgrade: true,
            }]
        );

        shutdown_tx.send(true).unwrap();
        drop(client);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("origin Upgrade handler remained active")
                .expect("origin Upgrade handler panicked")
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    fn header_limit_handler(
        protocol: HttpProtocol,
        calls: Arc<AtomicUsize>,
        upgrade_runtime: Arc<UpgradeRuntime>,
    ) -> (SharedConnectionHandler, ListenerConfig) {
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            Arc::new(HeaderLimitFactory { calls }),
            upgrade_runtime,
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            HttpProtocolSet::new(vec![protocol]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        (handler, config)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn missing_transparent_destination_is_an_internal_activation_failure() {
        let calls = Arc::new(AtomicUsize::new(0));
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            Arc::new(HeaderLimitFactory {
                calls: Arc::clone(&calls),
            }),
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::transparent_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(1)).unwrap(),
        )
        .unwrap();
        let (client, socket) = socket_pair().await;
        let (_shutdown_send, shutdown) = tokio::sync::watch::channel(false);

        assert!(matches!(
            handler
                .serve(config, socket, ConnectionShutdown::test(shutdown))
                .await,
            Err(ConnectionHandlerError::Internal(
                RuntimeError::ServiceFailure
            ))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(client);
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transparent_http_port_mismatch_rejects_before_request_factory_for_h1_and_h2() {
        for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
            for (destination_port, authority, accepted) in [
                (80, "example.test", true),
                (8080, "example.test:8080", true),
                (8080, "example.test", false),
                (80, "example.test:8080", false),
            ] {
                let calls = Arc::new(AtomicUsize::new(0));
                let upgrade_runtime = UpgradeRuntime::activate(UpgradeRuntimeLimits::new(
                    1,
                    64,
                    8,
                    Duration::from_secs(1),
                ))
                .unwrap();
                let (handler, _) = header_limit_handler(
                    protocol,
                    Arc::clone(&calls),
                    Arc::clone(&upgrade_runtime),
                );
                let config = ListenerConfig::transparent_http(
                    HttpProtocolSet::new(vec![protocol]).unwrap(),
                    ListenerIdentityContract::disabled(),
                    crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
                )
                .unwrap();
                let (mut client, mut socket) = socket_pair().await;
                socket.facts.original_destination = Some(std::net::SocketAddr::from((
                    Ipv4Addr::new(192, 0, 2, 1),
                    destination_port,
                )));
                let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                let handler_task = tokio::spawn(handler.serve(
                    config,
                    socket,
                    ConnectionShutdown::test(shutdown_rx),
                ));
                let status = if protocol == HttpProtocol::Http1 {
                    client.write_all(format!(
                        "GET /api HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
                    ).as_bytes()).await.unwrap();
                    let mut response = Vec::new();
                    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
                        .await
                        .unwrap()
                        .unwrap();
                    String::from_utf8_lossy(&response)
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .parse::<u16>()
                        .unwrap()
                } else {
                    let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
                    let (mut sender, connection) =
                        builder.handshake(TokioIo::new(client)).await.unwrap();
                    let connection_task = tokio::spawn(connection);
                    let response = sender
                        .send_request(
                            Request::builder()
                                .method("GET")
                                .uri(format!("http://{authority}/api"))
                                .body(TestBody::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = response.status().as_u16();
                    response.into_body().collect().await.unwrap();
                    drop(sender);
                    connection_task.abort();
                    let _ = connection_task.await;
                    status
                };
                assert_eq!(status, if accepted { 200 } else { 400 });
                assert_eq!(calls.load(Ordering::SeqCst), usize::from(accepted));
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), handler_task)
                        .await
                        .unwrap()
                        .unwrap()
                        .is_ok()
                );
                upgrade_runtime.shutdown_and_wait(None).await;
            }
        }
    }

    #[cfg(unix)]
    async fn run_h1_header_limit_probe(field_count: usize) -> (Vec<u8>, usize) {
        assert!(field_count >= 3);
        let calls = Arc::new(AtomicUsize::new(0));
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let (handler, config) = header_limit_handler(
            HttpProtocol::Http1,
            Arc::clone(&calls),
            Arc::clone(&upgrade_runtime),
        );
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));

        let mut wire =
            b"GET http://example.test/path HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\nConnection: close\r\n"
                .to_vec();
        for index in 0..field_count - 3 {
            wire.extend_from_slice(format!("X-Limit-{index}: v\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .expect("H1 header-limit probe did not reach EOF")
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("H1 header-limit handler did not stop")
            .expect("H1 header-limit handler panicked");
        assert!(result.is_ok());
        upgrade_runtime.shutdown_and_wait(None).await;
        (response, calls.load(Ordering::SeqCst))
    }

    #[cfg(unix)]
    async fn run_h2_header_limit_probe(field_count: usize) -> (StatusCode, usize) {
        assert!(field_count >= 2);
        let calls = Arc::new(AtomicUsize::new(0));
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let (handler, config) = header_limit_handler(
            HttpProtocol::Http2,
            Arc::clone(&calls),
            Arc::clone(&upgrade_runtime),
        );
        let (client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let (mut sender, connection) = builder.handshake(TokioIo::new(client)).await.unwrap();
        let connection_task = tokio::spawn(connection);

        let mut builder = Request::builder()
            .method("GET")
            .uri("http://example.test/path")
            .header("host", "example.test")
            .header("content-length", "0");
        for index in 0..field_count - 2 {
            let name = http::header::HeaderName::from_bytes(format!("x-limit-{index}").as_bytes())
                .unwrap();
            builder = builder.header(name, "v");
        }
        let response = sender
            .send_request(builder.body(TestBody::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        response.into_body().collect().await.unwrap();
        drop(sender);
        connection_task.abort();
        let _ = connection_task.await;
        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("H2 header-limit handler did not stop")
            .expect("H2 header-limit handler panicked");
        assert!(result.is_ok());
        upgrade_runtime.shutdown_and_wait(None).await;
        (status, calls.load(Ordering::SeqCst))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_header_field_limit_accepts_exact_and_rejects_one_over_for_h1_and_h2() {
        let (h1_exact, h1_exact_calls) = run_h1_header_limit_probe(MAX_HEADER_FIELDS).await;
        assert!(
            h1_exact.starts_with(b"HTTP/1.1 200 "),
            "exact-limit H1 request failed: {}",
            String::from_utf8_lossy(&h1_exact)
        );
        assert_eq!(h1_exact_calls, 1);

        let (h1_over, h1_over_calls) = run_h1_header_limit_probe(MAX_HEADER_FIELDS + 1).await;
        assert!(
            !h1_over.starts_with(b"HTTP/1.1 200 "),
            "over-limit H1 request reached the request factory"
        );
        assert_eq!(h1_over_calls, 0);

        let (h2_exact, h2_exact_calls) = run_h2_header_limit_probe(MAX_HEADER_FIELDS).await;
        assert_eq!(h2_exact, StatusCode::OK);
        assert_eq!(h2_exact_calls, 1);

        let (h2_over, h2_over_calls) = run_h2_header_limit_probe(MAX_HEADER_FIELDS + 1).await;
        assert_eq!(h2_over, StatusCode::BAD_REQUEST);
        assert_eq!(h2_over_calls, 0);
    }

    #[cfg(unix)]
    fn serve_forwarding_with_lifecycle(
        upgrade_runtime: Arc<UpgradeRuntime>,
        socket: AcceptedSocket,
        shutdown: ConnectionShutdown,
    ) -> (
        ConnectionFuture,
        mpsc::UnboundedReceiver<crate::HttpTerminalCause>,
    ) {
        struct Observer(mpsc::UnboundedSender<crate::HttpTerminalCause>);

        impl crate::TerminalLifecycleObserver for Observer {
            fn terminal(&self, report: crate::TerminalLifecycleReport) {
                let crate::TerminalLifecycleReport::Http { cause, .. } = report else {
                    panic!("ordinary request produced an upgrade report");
                };
                self.0.send(cause).unwrap();
            }
        }

        let (tx, rx) = mpsc::unbounded_channel();
        let factory = observation::observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                lifecycle: Some(Arc::new(Observer(tx))),
                ..ForwardTestOptions::default()
            },
        );
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            upgrade_runtime,
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        // Returning only the serving future releases the extra factory reference.
        (handler.serve(config, socket, shutdown), rx)
    }

    #[cfg(unix)]
    async fn assert_only_terminal(
        mut causes: mpsc::UnboundedReceiver<crate::HttpTerminalCause>,
        expected: crate::HttpTerminalCause,
    ) {
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(causes.recv().await, Some(expected));
            assert_eq!(causes.recv().await, None);
        })
        .await
        .expect("handler retained the terminal observer");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_half_closed_client_receives_delayed_response_from_shared_handler() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let (body_release_tx, body_release_rx) = tokio::sync::oneshot::channel();
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let request = read_http_head(&mut stream).await;
            assert!(request.starts_with(b"GET /delayed HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            body_release_rx.await.unwrap();
            stream.write_all(b"delayed-body!").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (serving, causes) = serve_forwarding_with_lifecycle(
            Arc::clone(&upgrade_runtime),
            socket,
            ConnectionShutdown::test(shutdown_rx),
        );
        let handler_task = tokio::spawn(serving);

        client
            .write_all(
                format!(
                    "GET http://{origin_address}/delayed HTTP/1.1\r\nHost: {origin_address}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let head = tokio::time::timeout(Duration::from_secs(2), read_http_head(&mut client))
            .await
            .expect("delayed response head remained active");
        assert!(
            head.starts_with(b"HTTP/1.1 200 "),
            "write-half-close lost the response head: {}",
            String::from_utf8_lossy(&head)
        );
        body_release_tx
            .send(())
            .expect("shared handler retained the delayed response body");
        let mut body = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut body))
            .await
            .expect("delayed response body remained active")
            .unwrap();
        assert_eq!(body, b"delayed-body!");

        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("shared handler retained the completed response")
            .expect("shared handler task panicked");
        assert!(result.is_ok());
        origin_task.await.unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
        assert_only_terminal(causes, crate::HttpTerminalCause::Completed).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reset_client_cancels_delayed_origin_response_in_shared_handler() {
        check_client_reset(true).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reset_client_cancels_before_origin_headers_without_peer_eof_observer() {
        check_client_reset(false).await;
    }

    #[cfg(unix)]
    async fn check_client_reset(send_headers: bool) {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let (body_release_tx, body_release_rx) = tokio::sync::oneshot::channel::<()>();
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let request = read_http_head(&mut stream).await;
            assert!(request.starts_with(b"GET /reset HTTP/1.1\r\n"));
            received_tx.send(()).unwrap();
            if send_headers {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
            }

            let mut byte = [0_u8; 1];
            tokio::select! {
                read = stream.read(&mut byte) => {
                    match read {
                        Ok(0) => {}
                        Err(error) if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::UnexpectedEof
                        ) => {}
                        outcome => panic!(
                            "origin observed an unexpected downstream cancellation outcome: {outcome:?}"
                        ),
                    }
                }
                release = body_release_rx => {
                    release.expect("origin body release sender was dropped");
                    panic!("origin body was released before downstream cancellation");
                }
            }
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (serving, causes) = serve_forwarding_with_lifecycle(
            Arc::clone(&upgrade_runtime),
            socket,
            ConnectionShutdown::test(shutdown_rx),
        );
        let handler_task = tokio::spawn(serving);

        client
            .write_all(
                format!(
                    "GET http://{origin_address}/reset HTTP/1.1\r\nHost: {origin_address}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), received_rx)
            .await
            .expect("origin never received the request")
            .unwrap();
        if send_headers {
            let head = tokio::time::timeout(Duration::from_secs(2), read_http_head(&mut client))
                .await
                .expect("reset response head remained active");
            assert!(
                head.starts_with(b"HTTP/1.1 200 "),
                "reset probe lost the response head: {}",
                String::from_utf8_lossy(&head)
            );
        }
        client.set_zero_linger().unwrap();
        drop(client);

        tokio::time::timeout(Duration::from_millis(500), origin_task)
            .await
            .expect("origin remained active after downstream reset")
            .expect("origin task panicked");
        let result = tokio::time::timeout(Duration::from_millis(500), handler_task)
            .await
            .expect("shared handler remained active after downstream reset")
            .expect("shared handler task panicked");
        assert!(result.is_ok());

        drop(body_release_tx);
        upgrade_runtime.shutdown_and_wait(None).await;
        assert_only_terminal(causes, crate::HttpTerminalCause::Cancelled).await;
    }

    #[cfg(unix)]
    async fn read_http_head(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8_192, "response head exceeded test bound");
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        head
    }

    #[cfg(unix)]
    async fn start_tunnel_server(
        timeout: Duration,
        panic_inner: bool,
    ) -> (
        TcpStream,
        TlsConnector,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<Result<(), ConnectionHandlerError>>,
        Arc<UpgradeRuntime>,
        Arc<http_access_mitm::MitmIdentityManager>,
        Arc<AtomicUsize>,
        TlsTestDirectory,
    ) {
        start_tunnel_server_with_context(timeout, panic_inner, None).await
    }

    #[cfg(unix)]
    async fn start_tunnel_server_with_context(
        timeout: Duration,
        panic_inner: bool,
        execution_context: Option<ExecutionContext>,
    ) -> (
        TcpStream,
        TlsConnector,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<Result<(), ConnectionHandlerError>>,
        Arc<UpgradeRuntime>,
        Arc<http_access_mitm::MitmIdentityManager>,
        Arc<AtomicUsize>,
        TlsTestDirectory,
    ) {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, ca_chain) = generated_acceptor(&directory);
        let connector = trusted_connector(ca_chain);
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(TunnelFactory {
            calls: Arc::clone(&calls),
            panic_inner,
            inner_barrier: None,
            expected_execution_context: execution_context.clone(),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(4, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            Some(acceptor),
            None,
            None,
        );
        let (client, socket) = socket_pair_with_context(None).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(
            handler.serve(
                tunnel_config(timeout)
                    .with_explicit_execution_context(execution_context)
                    .unwrap(),
                socket,
                ConnectionShutdown::test(shutdown_rx),
            ),
        );
        (
            client,
            connector,
            shutdown_tx,
            task,
            upgrade_runtime,
            manager,
            calls,
            directory,
        )
    }

    #[cfg(unix)]
    async fn establish_tunnel(
        mut client: TcpStream,
        connector: &TlsConnector,
    ) -> TlsStream<TcpStream> {
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let head = read_http_head(&mut client).await;
        assert!(
            head.starts_with(b"HTTP/1.1 200 "),
            "unexpected CONNECT response: {}",
            String::from_utf8_lossy(&head)
        );
        connector
            .connect(ServerName::try_from("example.test").unwrap(), client)
            .await
            .expect("CONNECT TLS handshake")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_bearer_retirement_terminates_active_recursive_connect_mitm() {
        assert_explicit_identity_retirement(
            ListenerIdentityContract::required_x_aw_identity_token(),
            format!(
                "{HTTP_IDENTITY_TOKEN_HEADER}: {}",
                String::from_utf8_lossy(TEST_IDENTITY_BEARER)
            ),
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn proxy_basic_retirement_terminates_active_recursive_connect_mitm() {
        assert_explicit_identity_retirement(
            ListenerIdentityContract::required_proxy_authorization_basic(),
            format!(
                "Proxy-Authorization: {}",
                proxy_basic_header("test-workload", TEST_IDENTITY_BEARER)
                    .to_str()
                    .unwrap()
            ),
        )
        .await;
    }

    #[cfg(unix)]
    async fn assert_explicit_identity_retirement(
        identity: ListenerIdentityContract,
        presentation: String,
    ) {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, ca_chain) = generated_acceptor(&directory);
        let connector = trusted_connector(ca_chain);
        let retirement = ForwardingCancellation::new();
        let inner_barrier = Arc::new(tokio::sync::Barrier::new(2));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(TunnelFactory {
            calls: Arc::new(AtomicUsize::new(0)),
            panic_inner: false,
            inner_barrier: Some(Arc::clone(&inner_barrier)),
            expected_execution_context: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(4, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            Arc::new(LifetimeHttpIdentityAdmission {
                identity: authenticated_test_identity().await,
                lifetime: retirement.clone(),
            }),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            Some(acceptor),
            None,
            None,
        );
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task = tokio::spawn(
            handler.serve(
                ListenerConfig::explicit_http(
                    HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                    Http1ConnectPolicy::Mitm,
                    identity,
                    crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
                )
                .unwrap(),
                socket,
                ConnectionShutdown::test(shutdown_rx),
            ),
        );
        client
            .write_all(
                format!(
                    "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n{presentation}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let head = read_http_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        let mut tls = connector
            .connect(ServerName::try_from("example.test").unwrap(), client)
            .await
            .unwrap();
        tls.write_all(b"GET /inside HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), inner_barrier.wait())
            .await
            .expect("recursive request did not reach product preparation");
        retirement.cancel();
        let mut wire = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut wire))
            .await
            .expect("retired recursive MITM request remained active");
        assert!(
            wire.is_empty(),
            "recursive request published after retirement: {}",
            String::from_utf8_lossy(&wire)
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("recursive MITM handler did not terminate")
                .unwrap()
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dynamic_attachment_reaches_request_admission_connect_and_inner_upgrade_preparation() {
        let dynamic = dynamic_test_identity("dynamic-workload", 7, "dynamic-facts");
        let expected = IdentityContext::Authenticated(dynamic.clone());

        // Request-scoped admission on an explicit listener.
        let request_calls = Arc::new(AtomicUsize::new(0));
        let request_identities = Arc::new(std::sync::Mutex::new(Vec::new()));
        let handled = dispatch_identity_test_request(
            &IdentityCaptureFactory {
                calls: Arc::clone(&request_calls),
                identities: Arc::clone(&request_identities),
            },
            &RecordingHttpIdentityAdmission {
                calls: Arc::new(AtomicUsize::new(0)),
                result: Ok(dynamic.clone()),
            },
            ListenerIdentityContract::required_x_aw_identity_token(),
            ConnectionAuthority::ExplicitHttp,
            Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri("http://example.test/resource")
                .header("host", "example.test")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(request_calls.load(Ordering::SeqCst), 1);
        {
            let request_identities = request_identities.lock().unwrap();
            assert_eq!(request_identities.as_slice(), [expected.clone()].as_slice());
            assert_eq!(
                dynamic_attachment_marker(&request_identities[0]),
                Some("dynamic-facts")
            );
        }

        // The outer CONNECT is admitted once; its bound identity owns the tunnel.
        let connect_identities = Arc::new(std::sync::Mutex::new(Vec::new()));
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let services = SharedHttpServices {
            http_bearer_admission: Arc::new(RecordingHttpIdentityAdmission {
                calls: Arc::new(AtomicUsize::new(0)),
                result: Ok(dynamic.clone()),
            }),
            factory: Arc::new(ConnectLocalFactory {
                calls: Arc::new(AtomicUsize::new(0)),
                empty_success: true,
                close_connection: false,
                captured_identities: Some(Arc::clone(&connect_identities)),
                execution_barrier: None,
            }),
            upgrade_runtime: Arc::clone(&upgrade_runtime),
            connect_mitm_tls: None,
        };
        let (_shutdown, cancellation) = live_request_cancellation();
        let approval = match evaluate_connect_request(
            &services,
            &ConnectionAuthority::ExplicitHttp,
            local_projection(),
            ListenerMode::ExplicitHttp,
            ListenerTransport::Tcp,
            false,
            ListenerIdentityContract::required_x_aw_identity_token(),
            BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            None,
            Some(Instant::now() + Duration::from_secs(1)),
            &cancellation,
            Some(&Arc::new(ConnectionAuthenticationAdmission::new(1))),
            Request::builder()
                .method("CONNECT")
                .version(Version::HTTP_11)
                .uri("example.test:443")
                .header("host", "example.test:443")
                .header(HTTP_IDENTITY_TOKEN_HEADER, TEST_IDENTITY_BEARER)
                .body(TestBody::empty())
                .unwrap(),
        )
        .await
        {
            Ok(approval) => approval,
            Err(handled) => panic!(
                "authenticated CONNECT was rejected with {}",
                handled.response.status()
            ),
        };
        assert_eq!(approval.identity.as_ref(), &expected);
        assert_eq!(
            dynamic_attachment_marker(approval.identity.as_ref()),
            Some("dynamic-facts")
        );
        {
            let connect_identities = connect_identities.lock().unwrap();
            assert_eq!(connect_identities.as_slice(), [expected.clone()].as_slice());
            assert_eq!(
                dynamic_attachment_marker(&connect_identities[0]),
                Some("dynamic-facts")
            );
        }

        // A request inside the tunnel, here an upgrade, inherits that identity.
        let inner_calls = Arc::new(AtomicUsize::new(0));
        let inner_identities = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut outer = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(())
            .unwrap();
        let authority = ConnectionAuthority::ConnectMitm {
            target: Box::new(reconcile_connect_outer_request(&mut outer).unwrap()),
            sni: None,
        };
        let (_inner_shutdown, inner_cancellation) = live_request_cancellation();
        let handled = dispatch_request(
            RequestDispatch {
                factory: &IdentityCaptureFactory {
                    calls: Arc::clone(&inner_calls),
                    identities: Arc::clone(&inner_identities),
                },
                http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                authentication_permits: None,
                authority: authority.request_evidence(),
                projection: local_projection(),
                connection_identity: approval.identity.clone(),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity: ListenerIdentityContract::required_x_aw_identity_token(),
                identity_deadline: Some(Instant::now() + Duration::from_secs(1)),
                cancellation: inner_cancellation,
                upgrade_context: None,
            },
            Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri("/socket")
                .header("host", "example.test")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .body(TestBody::empty())
                .unwrap(),
            &mut None,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(inner_calls.load(Ordering::SeqCst), 1);
        {
            let inner_identities = inner_identities.lock().unwrap();
            assert_eq!(inner_identities.as_slice(), [expected].as_slice());
            assert_eq!(
                dynamic_attachment_marker(&inner_identities[0]),
                Some("dynamic-facts")
            );
        }
        drop(approval);
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dynamic_attachment_survives_explicit_connect_and_recursive_mitm_request() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, ca_chain) = generated_acceptor(&directory);
        let connector = trusted_connector(ca_chain);
        let dynamic = dynamic_test_identity("dynamic-workload", 9, "tunnel-facts");
        let prepared = Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(IdentityRecordingFactory {
            inner: Arc::new(TunnelFactory {
                calls: Arc::clone(&calls),
                panic_inner: false,
                inner_barrier: None,
                expected_execution_context: None,
            }),
            prepared: Arc::clone(&prepared),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(4, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            Arc::new(LifetimeHttpIdentityAdmission {
                identity: dynamic.clone(),
                lifetime: ForwardingCancellation::new(),
            }),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            Some(acceptor),
            None,
            None,
        );
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task = tokio::spawn(
            handler.serve(
                ListenerConfig::explicit_http(
                    HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                    Http1ConnectPolicy::Mitm,
                    ListenerIdentityContract::required_x_aw_identity_token(),
                    crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
                )
                .unwrap(),
                socket,
                ConnectionShutdown::test(shutdown_rx),
            ),
        );
        client
            .write_all(
                format!(
                    "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\
                     {HTTP_IDENTITY_TOKEN_HEADER}: {}\r\n\r\n",
                    String::from_utf8_lossy(TEST_IDENTITY_BEARER)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let head = read_http_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        let mut tunnel = connector
            .connect(ServerName::try_from("example.test").unwrap(), client)
            .await
            .unwrap();
        tunnel
            .write_all(b"GET /inside HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), tunnel.read_to_end(&mut response))
            .await
            .expect("recursive request did not complete")
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Preparation saw the outer CONNECT first and then the inner request,
        // each with the complete dynamic identity and its attachment.
        let expected = IdentityContext::Authenticated(dynamic);
        {
            let prepared = prepared.lock().unwrap();
            assert_eq!(prepared.as_slice(), [expected.clone(), expected].as_slice());
            for identity in prepared.iter() {
                assert_eq!(dynamic_attachment_marker(identity), Some("tunnel-facts"));
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("recursive MITM handler did not terminate")
                .unwrap()
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn origin_dynamic_identities_keep_attachments_and_retire_independently() {
        fn bearer_request(uri: &str, bearer: &[u8], body: TestBody) -> Request<TestBody> {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", std::str::from_utf8(bearer).unwrap()),
                )
                .body(body)
                .unwrap()
        }

        let first_identity = dynamic_test_identity("origin-first", 1, "first-facts");
        let second_identity = dynamic_test_identity("origin-second", 2, "second-facts");
        let first_retirement = ForwardingCancellation::new();
        let second_retirement = ForwardingCancellation::new();
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        // The test is the third party to each rendezvous, so it knows when
        // both concurrent requests have completed product preparation.
        let prepared = Arc::new(tokio::sync::Barrier::new(3));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(OriginIntegrationFactory {
            observations: Arc::clone(&observations),
            prepared: Some(Arc::clone(&prepared)),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let directory = TlsTestDirectory::new();
        let protocols = HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap();
        let handler = SharedConnectionHandler::new(
            Arc::new(DynamicOriginAdmission {
                first: (first_identity.clone(), first_retirement.clone()),
                second: (second_identity.clone(), second_retirement.clone()),
            }),
            factory,
            Arc::clone(&upgrade_runtime),
            Some(origin_static_tls(&directory, protocols.clone())),
            None,
            None,
            None,
        );
        let config = ListenerConfig::origin_https(
            protocols,
            ListenerIdentityContract::required_authorization_bearer(),
            None,
            Duration::from_secs(2),
            crate::ListenerLimits::new(1, 2, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (client, socket) = socket_pair().await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        let tls = origin_tls_connector(b"h2")
            .connect(
                ServerName::try_from("ec-fixture.example.test").unwrap(),
                client,
            )
            .await
            .unwrap();
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let (mut sender, connection) = builder.handshake(TokioIo::new(tls)).await.unwrap();
        let connection_task = tokio::spawn(connection);

        // Both identities from the one admission source complete an exchange;
        // rule evaluation reads each identity's own attachment.
        let (mut first_body_tx, first_body) = TestBody::channel();
        let first_response = tokio::spawn(sender.send_request(bearer_request(
            "https://alpha.example/upload",
            ORIGIN_IDENTITY_BEARER_A,
            first_body,
        )));
        std::future::poll_fn(|context| sender.poll_ready(context))
            .await
            .unwrap();
        let (mut second_body_tx, second_body) = TestBody::channel();
        let second_response = tokio::spawn(sender.send_request(bearer_request(
            "https://beta.example/upload",
            ORIGIN_IDENTITY_BEARER_B,
            second_body,
        )));
        tokio::time::timeout(Duration::from_secs(2), prepared.wait())
            .await
            .expect("both dynamic identities did not reach product preparation");
        for body in [&mut first_body_tx, &mut second_body_tx] {
            body.send_data(bytes::Bytes::from_static(b"body"))
                .await
                .unwrap();
            body.send_trailers(http::HeaderMap::new()).await.unwrap();
        }
        for response in [first_response, second_response] {
            let response = tokio::time::timeout(Duration::from_secs(2), response)
                .await
                .expect("dynamic identity exchange did not finish")
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "stream-body"
            );
        }
        {
            let mut observations = observations.lock().unwrap().clone();
            observations.sort_by(|left, right| left.url.cmp(&right.url));
            assert_eq!(observations.len(), 2);
            assert_eq!(
                observations[0].identity,
                IdentityContext::Authenticated(first_identity)
            );
            assert_eq!(
                dynamic_attachment_marker(&observations[0].identity),
                Some("first-facts")
            );
            assert_eq!(
                observations[1].identity,
                IdentityContext::Authenticated(second_identity)
            );
            assert_eq!(
                dynamic_attachment_marker(&observations[1].identity),
                Some("second-facts")
            );
        }

        // Hold one live exchange per identity, then retire only the first.
        std::future::poll_fn(|context| sender.poll_ready(context))
            .await
            .unwrap();
        let (first_body_tx, first_body) = TestBody::channel();
        let first_response = tokio::spawn(sender.send_request(bearer_request(
            "https://alpha.example/held",
            ORIGIN_IDENTITY_BEARER_A,
            first_body,
        )));
        std::future::poll_fn(|context| sender.poll_ready(context))
            .await
            .unwrap();
        let (mut second_body_tx, second_body) = TestBody::channel();
        let second_response = tokio::spawn(sender.send_request(bearer_request(
            "https://beta.example/held",
            ORIGIN_IDENTITY_BEARER_B,
            second_body,
        )));
        tokio::time::timeout(Duration::from_secs(2), prepared.wait())
            .await
            .expect("both held exchanges did not reach product preparation");
        first_retirement.cancel();
        let retired = tokio::time::timeout(Duration::from_secs(2), first_response)
            .await
            .expect("retired identity's exchange did not end")
            .unwrap()
            .unwrap();
        assert_eq!(retired.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(retired.headers()[CACHE_CONTROL], "no-store");
        drop(first_body_tx);

        // The second identity is untouched: its capability is live and its
        // held exchange still completes through rule evaluation.
        assert!(!second_retirement.is_cancelled());
        assert!(!second_response.is_finished());
        second_body_tx
            .send_data(bytes::Bytes::from_static(b"body"))
            .await
            .unwrap();
        second_body_tx
            .send_trailers(http::HeaderMap::new())
            .await
            .unwrap();
        let survivor = tokio::time::timeout(Duration::from_secs(2), second_response)
            .await
            .expect("surviving identity's exchange did not finish")
            .unwrap()
            .unwrap();
        assert_eq!(survivor.status(), StatusCode::OK);
        assert_eq!(
            survivor.into_body().collect().await.unwrap().to_bytes(),
            "stream-body"
        );
        {
            let observations = observations.lock().unwrap();
            assert_eq!(observations.len(), 3);
            assert_eq!(observations[2].url, "https://beta.example/held");
            assert_eq!(
                dynamic_attachment_marker(&observations[2].identity),
                Some("second-facts")
            );
        }

        // A retired identity is refused before product preparation.
        std::future::poll_fn(|context| sender.poll_ready(context))
            .await
            .unwrap();
        let refused = tokio::time::timeout(
            Duration::from_secs(2),
            sender.send_request(bearer_request(
                "https://alpha.example/again",
                ORIGIN_IDENTITY_BEARER_A,
                TestBody::empty(),
            )),
        )
        .await
        .expect("retired identity's new request did not end")
        .unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(observations.lock().unwrap().len(), 3);

        drop(sender);
        shutdown_tx.send(true).unwrap();
        connection_task.abort();
        let _ = connection_task.await;
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("origin H2 handler remained active")
                .expect("origin H2 handler panicked")
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn request_dispatch_reconciles_frames_sanitizes_and_executes_local_response() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory = LocalFactory {
            calls: Arc::clone(&calls),
            close_connection: false,
        };
        let request = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri("http://EXAMPLE.test.:80/a/../path")
            .header("host", "example.test")
            .header("content-length", "0")
            .body(TestBody::empty())
            .unwrap();
        let mut handled = dispatch_request(
            RequestDispatch {
                factory: &factory,
                http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                authentication_permits: None,
                projection: local_projection(),
                connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                    IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity: ListenerIdentityContract::disabled(),
                identity_deadline: None,
                cancellation: disabled_request_cancellation(),
                authority: ConnectionAuthorityEvidence {
                    ingress_mode: http_access_types::IngressMode::ExplicitHttp,
                    connect_authority: None,
                    sni: None,
                    destination_port: None,
                },
                upgrade_context: None,
            },
            request,
            &mut None,
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(handled.response.status(), StatusCode::OK);
        assert!(!handled.response.headers().contains_key(CACHE_CONTROL));
        let Poll::Ready(Some(Ok(frame))) = std::pin::Pin::new(handled.response.body_mut())
            .poll_frame(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        else {
            panic!("expected local body");
        };
        let chunk = frame
            .into_data()
            .unwrap_or_else(|_| panic!("expected local body data"));
        assert_eq!(bytes::Buf::chunk(&chunk), b"served");
    }

    #[tokio::test]
    async fn request_target_rejection_is_observed_once_without_raw_target_or_product_prepare() {
        const SECRET_QUERY_VALUE: &str = "oauth-state-secret-marker";

        let factory = PrePolicyRejectionFactory {
            prepare_calls: AtomicUsize::new(0),
            rejections: std::sync::Mutex::new(Vec::new()),
        };
        let execution_context = ExecutionContext::new("workstation-browser").unwrap();
        let request = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .uri(format!(
                "http://example.test/%252Fadmin?state={SECRET_QUERY_VALUE}"
            ))
            .header("host", "example.test")
            .body(TestBody::empty())
            .unwrap();

        let handled = dispatch_request(
            RequestDispatch {
                factory: &factory,
                http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                authentication_permits: None,
                projection: local_projection(),
                connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                    IdentityContext::Disabled,
                )),
                execution_context: Some(execution_context.clone()),
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity: ListenerIdentityContract::disabled(),
                identity_deadline: None,
                cancellation: disabled_request_cancellation(),
                authority: ConnectionAuthorityEvidence {
                    ingress_mode: http_access_types::IngressMode::ExplicitHttp,
                    connect_authority: None,
                    sni: None,
                    destination_port: None,
                },
                upgrade_context: None,
            },
            request,
            &mut None,
        )
        .await;

        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(factory.prepare_calls.load(Ordering::SeqCst), 0);
        let rejections = factory.rejections.lock().unwrap();
        assert_eq!(rejections.len(), 1);
        let (context, rejection) = &rejections[0];
        assert_eq!(context.listener_mode(), ListenerMode::ExplicitHttp);
        assert_eq!(context.listener_transport(), ListenerTransport::Tcp);
        assert_eq!(context.method().map(HttpMethod::as_str), Some("GET"));
        assert_eq!(context.projection(), &local_projection());
        assert_eq!(
            context.identity_attribution().state(),
            access_identity::IdentityState::Disabled
        );
        assert_eq!(context.execution_context(), Some(&execution_context));
        assert_eq!(rejection.stage(), "request_target_reconciliation");
        assert_eq!(rejection.as_str(), "invalid_url_ambiguous_double_encoding");
        assert_eq!(
            rejection.decision_reason(),
            DecisionReason::new(DecisionReasonCategory::Transport, 1008)
        );
        assert_eq!(
            SharedPrePolicyRejection::diagnostic_for_decision_reason(rejection.decision_reason()),
            Some((
                "request_target_reconciliation",
                "invalid_url_ambiguous_double_encoding"
            ))
        );
        assert_eq!(
            *rejection,
            SharedPrePolicyRejection::RequestTarget(SharedRequestTargetRejection::InvalidUrl(
                http_access_url::UrlError::AmbiguousDoubleEncoding,
            ),)
        );
        let safe_observation = format!("{context:?} {rejection:?}");
        assert!(!safe_observation.contains(SECRET_QUERY_VALUE));
        assert!(!safe_observation.contains("%252Fadmin"));
    }

    #[tokio::test]
    async fn request_target_rejection_with_noncanonical_method_does_not_panic() {
        let factory = PrePolicyRejectionFactory {
            prepare_calls: AtomicUsize::new(0),
            rejections: std::sync::Mutex::new(Vec::new()),
        };
        let request = Request::builder()
            .method(http::Method::from_bytes(b"get").unwrap())
            .version(Version::HTTP_11)
            .uri("/origin-form")
            .header("host", "example.test")
            .body(TestBody::empty())
            .unwrap();

        let handled = dispatch_request(
            RequestDispatch {
                factory: &factory,
                http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                authentication_permits: None,
                projection: local_projection(),
                connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                    IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity: ListenerIdentityContract::disabled(),
                identity_deadline: None,
                cancellation: disabled_request_cancellation(),
                authority: ConnectionAuthorityEvidence {
                    ingress_mode: http_access_types::IngressMode::ExplicitHttp,
                    connect_authority: None,
                    sni: None,
                    destination_port: None,
                },
                upgrade_context: None,
            },
            request,
            &mut None,
        )
        .await;

        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(factory.prepare_calls.load(Ordering::SeqCst), 0);
        let rejections = factory.rejections.lock().unwrap();
        assert_eq!(rejections.len(), 1);
        assert_eq!(rejections[0].0.method(), None);
        assert_eq!(rejections[0].1.as_str(), "request_target_form");
    }

    #[tokio::test]
    async fn explicit_and_origin_local_policy_failures_are_non_cacheable() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory = DeniedUpgradeFactory {
            calls: Arc::clone(&calls),
        };
        for (authority, uri) in [
            (
                ConnectionAuthority::ExplicitHttp,
                "http://example.test/socket",
            ),
            (ConnectionAuthority::OriginHttp, "/socket"),
        ] {
            let request = Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri(uri)
                .header("host", "example.test")
                .body(TestBody::empty())
                .unwrap();
            let handled = dispatch_request(
                RequestDispatch {
                    factory: &factory,
                    http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                    authentication_permits: None,
                    projection: local_projection(),
                    connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                        IdentityContext::Disabled,
                    )),
                    execution_context: None,
                    listener_transport: ListenerTransport::Tcp,
                    listener_connect_denied: false,
                    identity: ListenerIdentityContract::disabled(),
                    identity_deadline: None,
                    cancellation: disabled_request_cancellation(),
                    authority: authority.request_evidence(),
                    upgrade_context: None,
                },
                request,
                &mut None,
            )
            .await;
            assert_eq!(handled.response.status(), StatusCode::FORBIDDEN);
            assert_eq!(handled.response.headers()[CACHE_CONTROL], "no-store");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn h2_local_close_decision_cancels_only_the_current_stream() {
        let calls = Arc::new(AtomicUsize::new(0));
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(30)))
                .unwrap();
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 2, Duration::from_secs(1)).unwrap(),
        )
        .unwrap();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (handoff_tx, _handoff_rx) = mpsc::channel(1);
        let connection_close = Arc::new(ConnectionClose::default());

        for (close_connection, expected_cancelled) in [(true, true), (false, false)] {
            let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(LocalFactory {
                calls: Arc::clone(&calls),
                close_connection,
            });
            let service = RequestService {
                services: SharedHttpServices {
                    http_bearer_admission: disabled_http_bearer_admission(),
                    factory,
                    upgrade_runtime: Arc::clone(&upgrade_runtime),
                    connect_mitm_tls: None,
                },
                authority: Arc::new(ConnectionAuthority::ExplicitHttp),
                projection: local_projection(),
                identity: BoundIdentity::from_context_for_test(Arc::new(
                    access_identity::IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                config: config.clone(),
                connect_policy: Http1ConnectPolicy::Deny,
                protocol: HttpProtocol::Http2,
                validation: None,
                close: Arc::clone(&connection_close),
                shutdown: ConnectionShutdown::test(shutdown_rx.clone()),
                handoff_tx: handoff_tx.clone(),
                authentication_permits: None,
            };
            let request = Request::builder()
                .method("GET")
                .version(Version::HTTP_2)
                .uri("http://example.test/path")
                .header("host", "example.test")
                .header("content-length", "0")
                .body(TestBody::empty())
                .unwrap();
            let cancellation = H2StreamCancellation::test();
            let response = Box::pin(cancellation.scope(async move {
                let evidence = service.authority.request_evidence();
                let handled = dispatch_request(
                    RequestDispatch {
                        factory: service.services.factory.as_ref(),
                        http_bearer_admission: service.services.http_bearer_admission.as_ref(),
                        authentication_permits: None,
                        authority: evidence,
                        projection: service.projection.clone(),
                        connection_identity: service.identity.clone(),
                        execution_context: service.execution_context.clone(),
                        listener_transport: service.listener_transport,
                        listener_connect_denied: false,
                        identity: service.config.identity(),
                        identity_deadline: None,
                        cancellation: disabled_request_cancellation(),
                        upgrade_context: None,
                    },
                    request,
                    &mut None,
                )
                .await;
                if handled.close_connection {
                    H2StreamCancellation::current().unwrap().cancel();
                    tokio::task::yield_now().await;
                }
                handled.response
            }))
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(cancellation.is_cancelled(), expected_cancelled);
        }

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(!connection_close.closed.load(Ordering::Acquire));
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn h2_local_close_resets_only_the_unread_stream_and_preserves_sibling() {
        verify_h2_local_disposition(true).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn h2_local_unavailable_publishes_503_during_an_upload_and_preserves_sibling() {
        verify_h2_local_disposition(false).await;
    }

    #[cfg(unix)]
    async fn verify_h2_local_disposition(reset: bool) {
        let calls = Arc::new(AtomicUsize::new(0));
        let execution_context = ExecutionContext::new("internal").unwrap();
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(H2ConcurrentLocalFactory {
            calls: Arc::clone(&calls),
            prepared: Arc::new(tokio::sync::Barrier::new(2)),
            expected_execution_context: execution_context.clone(),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 2, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (client, mut socket) = socket_pair().await;
        socket.facts.execution_context = Some(execution_context);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let (mut sender, connection) = builder.handshake(TokioIo::new(client)).await.unwrap();
        let connection_task = tokio::spawn(connection);

        let (close_body_tx, close_body) = TestBody::channel();
        let close_request = Request::builder()
            .method("POST")
            .uri(if reset {
                "http://example.test/close"
            } else {
                "http://example.test/unavailable"
            })
            .body(close_body)
            .unwrap();
        let close_response = sender.send_request(close_request);
        std::future::poll_fn(|context| sender.poll_ready(context))
            .await
            .unwrap();
        let sibling_request = Request::builder()
            .method("GET")
            .uri("http://example.test/sibling")
            .body(TestBody::empty())
            .unwrap();
        let sibling_response = sender.send_request(sibling_request);
        let (close_result, sibling_result) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(close_response, sibling_response)
        })
        .await
        .expect("concurrent H2 streams did not terminate");

        if reset {
            let close_failed = match close_result {
                Err(_) => true,
                Ok(response) => response.into_body().collect().await.is_err(),
            };
            assert!(close_failed, "closing H2 stream completed successfully");
        } else {
            let local = close_result.expect("a local refusal must publish its response");
            assert_eq!(local.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                local.into_body().collect().await.unwrap().to_bytes(),
                "unavailable"
            );
        }
        let sibling = sibling_result.expect("sibling H2 stream remains usable");
        assert_eq!(sibling.status(), StatusCode::OK);
        assert_eq!(
            sibling.into_body().collect().await.unwrap().to_bytes(),
            "served"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        drop(close_body_tx);
        drop(sender);
        shutdown_tx.send(true).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("H2 handler did not shut down")
            .expect("H2 handler task panicked");
        assert!(result.is_ok());
        let _ = tokio::time::timeout(Duration::from_secs(2), connection_task).await;
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn ambiguous_body_framing_is_rejected_before_factory_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory = LocalFactory {
            calls: Arc::clone(&calls),
            close_connection: false,
        };
        let request = Request::builder()
            .method("POST")
            .version(Version::HTTP_11)
            .uri("http://example.test/path")
            .header("host", "example.test")
            .header("content-length", "1")
            .header("transfer-encoding", "chunked")
            .body(TestBody::empty())
            .unwrap();
        let handled = dispatch_request(
            RequestDispatch {
                factory: &factory,
                http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                authentication_permits: None,
                projection: local_projection(),
                connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                    IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_transport: ListenerTransport::Tcp,
                listener_connect_denied: false,
                identity: ListenerIdentityContract::disabled(),
                identity_deadline: None,
                cancellation: disabled_request_cancellation(),
                authority: ConnectionAuthorityEvidence {
                    ingress_mode: http_access_types::IngressMode::ExplicitHttp,
                    connect_authority: None,
                    sni: None,
                    destination_port: None,
                },
                upgrade_context: None,
            },
            request,
            &mut None,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordinary_preparation_rejection_is_bad_request_and_internal_failure_remains_500() {
        for (error, expected_status) in [
            (RuntimeError::RequestRejected, StatusCode::BAD_REQUEST),
            (
                RuntimeError::ServiceFailure,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let factory = PreparationErrorFactory { error };
            let request = Request::builder()
                .method("GET")
                .version(Version::HTTP_11)
                .uri("http://example.test/path")
                .header("host", "example.test")
                .body(TestBody::empty())
                .unwrap();
            let handled = dispatch_request(
                RequestDispatch {
                    factory: &factory,
                    http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
                    authentication_permits: None,
                    projection: local_projection(),
                    connection_identity: BoundIdentity::from_context_for_test(Arc::new(
                        IdentityContext::Disabled,
                    )),
                    execution_context: None,
                    listener_transport: ListenerTransport::Tcp,
                    listener_connect_denied: false,
                    identity: ListenerIdentityContract::disabled(),
                    identity_deadline: None,
                    cancellation: disabled_request_cancellation(),
                    authority: ConnectionAuthorityEvidence {
                        ingress_mode: http_access_types::IngressMode::ExplicitHttp,
                        connect_authority: None,
                        sni: None,
                        destination_port: None,
                    },
                    upgrade_context: None,
                },
                request,
                &mut None,
            )
            .await;

            assert_eq!(handled.response.status(), expected_status);
        }
    }

    #[tokio::test]
    async fn connect_preparation_rejection_is_bad_request() {
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(PreparationErrorFactory {
            error: RuntimeError::RequestRejected,
        });
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled =
            connect_dispatch_for_test(factory, ConnectionAuthority::ExplicitHttp, false, request)
                .await;

        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(handled.disposition, RequestDisposition::Close);
    }

    #[tokio::test]
    async fn outer_connect_target_rejections_are_observed_once_per_request() {
        let factory = Arc::new(PrePolicyRejectionFactory {
            prepare_calls: AtomicUsize::new(0),
            rejections: std::sync::Mutex::new(Vec::new()),
        });
        let portless = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test")
            .header("host", "example.test")
            .body(TestBody::empty())
            .unwrap();
        let handled = connect_dispatch_for_test(
            Arc::clone(&factory) as Arc<dyn StandaloneRequestFactory>,
            ConnectionAuthority::ExplicitHttp,
            false,
            portless,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);

        let h2 = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_2)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled = connect_dispatch_for_test(
            Arc::clone(&factory) as Arc<dyn StandaloneRequestFactory>,
            ConnectionAuthority::ExplicitHttp,
            false,
            h2,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);

        assert_eq!(factory.prepare_calls.load(Ordering::SeqCst), 0);
        let rejections = factory.rejections.lock().unwrap();
        assert_eq!(rejections.len(), 2);
        assert_eq!(
            rejections[0].0.method().map(HttpMethod::as_str),
            Some("CONNECT")
        );
        assert_eq!(rejections[0].1.as_str(), "missing_connect_port");
        assert_eq!(
            rejections[0].1.decision_reason(),
            DecisionReason::new(DecisionReasonCategory::Transport, 1110)
        );
        assert_eq!(rejections[1].1.as_str(), "unsupported_connect_version");
        assert_eq!(
            rejections[1].1.decision_reason(),
            DecisionReason::new(DecisionReasonCategory::Transport, 1111)
        );
    }

    #[tokio::test]
    async fn connect_on_origin_listener_observes_request_target_form_once() {
        let factory = Arc::new(PrePolicyRejectionFactory {
            prepare_calls: AtomicUsize::new(0),
            rejections: std::sync::Mutex::new(Vec::new()),
        });
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled = connect_dispatch_for_mode_test(
            Arc::clone(&factory) as Arc<dyn StandaloneRequestFactory>,
            ConnectionAuthority::OriginHttp,
            ListenerMode::OriginHttp,
            false,
            request,
        )
        .await;

        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(factory.prepare_calls.load(Ordering::SeqCst), 0);
        let rejections = factory.rejections.lock().unwrap();
        assert_eq!(rejections.len(), 1);
        assert_eq!(rejections[0].0.listener_mode(), ListenerMode::OriginHttp);
        assert_eq!(rejections[0].1.as_str(), "request_target_form");
        assert_eq!(
            rejections[0].1.decision_reason(),
            DecisionReason::new(DecisionReasonCategory::Transport, 1100)
        );
    }

    #[tokio::test]
    async fn nested_connect_observes_request_target_form_once() {
        let factory = Arc::new(PrePolicyRejectionFactory {
            prepare_calls: AtomicUsize::new(0),
            rejections: std::sync::Mutex::new(Vec::new()),
        });
        let mut outer = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(())
            .unwrap();
        let target = reconcile_connect_outer_request(&mut outer).unwrap();
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled = connect_dispatch_for_mode_test(
            Arc::clone(&factory) as Arc<dyn StandaloneRequestFactory>,
            ConnectionAuthority::ConnectMitm {
                target: Box::new(target),
                sni: None,
            },
            ListenerMode::ExplicitHttp,
            true,
            request,
        )
        .await;

        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(factory.prepare_calls.load(Ordering::SeqCst), 0);
        let rejections = factory.rejections.lock().unwrap();
        assert_eq!(rejections.len(), 1);
        assert_eq!(rejections[0].0.listener_mode(), ListenerMode::ExplicitHttps);
        assert_eq!(rejections[0].1.as_str(), "request_target_form");
    }

    #[tokio::test]
    async fn outer_connect_rejects_nonempty_framing_before_factory_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
            calls: Arc::clone(&calls),
            empty_success: true,
            close_connection: false,
            captured_identities: None,
            execution_barrier: None,
        });
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .header("content-length", "1")
            .body(TestBody::empty())
            .unwrap();
        let handled =
            connect_dispatch_for_test(factory, ConnectionAuthority::ExplicitHttp, false, request)
                .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(handled.disposition, RequestDisposition::Close);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn h2_connect_header_field_limit_accepts_exact_and_rejects_one_over() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
            calls: Arc::clone(&calls),
            empty_success: true,
            close_connection: false,
            captured_identities: None,
            execution_barrier: None,
        });

        for (field_count, exceeds_limit) in
            [(MAX_HEADER_FIELDS, false), (MAX_HEADER_FIELDS + 1, true)]
        {
            let passed_guard = Arc::new(AtomicUsize::new(0));
            let mut builder = Request::builder()
                .method("CONNECT")
                .version(Version::HTTP_2)
                .uri("example.test:443")
                .header("host", "example.test:443");
            for index in 0..field_count - 1 {
                let name = http::header::HeaderName::from_bytes(
                    format!("x-connect-limit-{index}").as_bytes(),
                )
                .unwrap();
                builder = builder.header(name, "v");
            }
            let mut request = builder.body(TestBody::empty()).unwrap();
            request
                .extensions_mut()
                .insert(ConnectHeaderLimitPassMarker(Arc::clone(&passed_guard)));
            assert_eq!(request.headers().len(), field_count);
            assert_eq!(
                request_header_field_limit_exceeded(request.headers().len()),
                exceeds_limit
            );

            let handled = connect_dispatch_for_test(
                Arc::clone(&factory),
                ConnectionAuthority::ExplicitHttp,
                true,
                request,
            )
            .await;
            assert_eq!(handled.response.version(), Version::HTTP_2);
            assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
            assert!(!handled.close_connection);
            assert_eq!(handled.disposition, RequestDisposition::Close);
            drop(handled.response);
            assert_eq!(
                passed_guard.load(Ordering::SeqCst),
                usize::from(!exceeds_limit)
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn nested_connect_is_rejected_before_factory_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
            calls: Arc::clone(&calls),
            empty_success: true,
            close_connection: false,
            captured_identities: None,
            execution_barrier: None,
        });
        let mut outer = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(())
            .unwrap();
        let target = reconcile_connect_outer_request(&mut outer).unwrap();
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled = connect_dispatch_for_test(
            factory,
            ConnectionAuthority::ConnectMitm {
                target: Box::new(target),
                sni: None,
            },
            true,
            request,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn exact_empty_local_connect_success_reaches_mitm_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
            calls: Arc::clone(&calls),
            empty_success: true,
            close_connection: false,
            captured_identities: None,
            execution_barrier: None,
        });
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled =
            connect_dispatch_for_test(factory, ConnectionAuthority::ExplicitHttp, false, request)
                .await;
        assert_eq!(handled.response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(handled.close_connection);
        assert_eq!(handled.disposition, RequestDisposition::Close);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn outer_connect_forward_terminal_is_rejected_before_forwarding_preparation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let preparation_attempts = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectForwardFactory {
            calls: Arc::clone(&calls),
            preparation_attempts: Arc::clone(&preparation_attempts),
        });
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();

        let handled =
            connect_dispatch_for_test(factory, ConnectionAuthority::ExplicitHttp, false, request)
                .await;

        assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(preparation_attempts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn nonempty_or_closing_local_connect_success_is_rejected_before_mitm_preparation() {
        for (empty_success, close_connection) in [(false, false), (true, true)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ConnectLocalFactory {
                calls: Arc::clone(&calls),
                empty_success,
                close_connection,
                captured_identities: None,
                execution_barrier: None,
            });
            let request = Request::builder()
                .method("CONNECT")
                .version(Version::HTTP_11)
                .uri("example.test:443")
                .header("host", "example.test:443")
                .body(TestBody::empty())
                .unwrap();
            let handled = connect_dispatch_for_test(
                factory,
                ConnectionAuthority::ExplicitHttp,
                false,
                request,
            )
            .await;
            assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_publishes_only_after_identity_preparation_and_serves_recursive_h1() {
        let (client, connector, _shutdown, task, upgrade_runtime, manager, calls, _directory) =
            start_tunnel_server_with_context(
                Duration::from_secs(2),
                false,
                Some(ExecutionContext::new("internal").unwrap()),
            )
            .await;
        let mut tunnel = establish_tunnel(client, &connector).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!task.is_finished(), "handler released an active tunnel");

        tunnel
            .write_all(b"GET /inside HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tunnel.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert!(
            response
                .windows(b"inside".len())
                .any(|part| part == b"inside")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("handler retained completed recursive session")
            .unwrap()
            .unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_tls_handshake_uses_the_prepublication_absolute_deadline() {
        let (mut client, connector, _shutdown, task, upgrade_runtime, manager, calls, _directory) =
            start_tunnel_server(Duration::from_millis(500), false).await;
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let head = read_http_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        tokio::time::sleep(Duration::from_millis(650)).await;

        let handshake = connector
            .connect(ServerName::try_from("example.test").unwrap(), client)
            .await;
        assert!(handshake.is_err(), "CONNECT deadline was reset after 200");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("expired CONNECT session remained owned")
            .unwrap()
            .unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_joins_an_active_recursive_connect_session() {
        let (client, connector, shutdown, task, upgrade_runtime, manager, calls, _directory) =
            start_tunnel_server(Duration::from_secs(2), false).await;
        let mut tunnel = establish_tunnel(client, &connector).await;
        assert!(!task.is_finished(), "handler released an active tunnel");
        shutdown.send(true).unwrap();

        let mut drained = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), tunnel.read_to_end(&mut drained)).await;
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("shutdown did not join recursive session")
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nested_connect_is_denied_on_the_recursive_tls_connection() {
        let (client, connector, _shutdown, task, upgrade_runtime, manager, calls, _directory) =
            start_tunnel_server(Duration::from_secs(2), false).await;
        let mut tunnel = establish_tunnel(client, &connector).await;
        tunnel
            .write_all(b"CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n")
            .await
            .unwrap();
        let head = read_http_head(&mut tunnel).await;
        assert!(
            head.starts_with(b"HTTP/1.1 400 "),
            "unexpected nested CONNECT response: {}",
            String::from_utf8_lossy(&head)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(tunnel);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("denied nested CONNECT remained active")
            .unwrap()
            .unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn owned_recursive_task_panic_escalates_as_service_failure() {
        let (client, connector, _shutdown, task, upgrade_runtime, manager, _calls, _directory) =
            start_tunnel_server(Duration::from_secs(2), true).await;
        let mut tunnel = establish_tunnel(client, &connector).await;
        tunnel
            .write_all(b"GET /inside HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("panicked recursive task remained owned")
            .expect("listener handler task panicked");
        assert!(matches!(
            result,
            Err(ConnectionHandlerError::Internal(
                RuntimeError::ServiceFailure
            ))
        ));
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn malformed_input_and_client_eof_remain_connection_local() {
        for malformed in [true, false] {
            let (
                mut client,
                _connector,
                _shutdown,
                task,
                upgrade_runtime,
                manager,
                calls,
                _directory,
            ) = start_tunnel_server(Duration::from_secs(2), false).await;
            if malformed {
                client.write_all(b"NOT HTTP\r\n\r\n").await.unwrap();
            }
            client.shutdown().await.unwrap();
            let result = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("client-local connection failure remained active")
                .expect("listener handler task panicked");
            assert!(result.is_ok());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            upgrade_runtime.shutdown_and_wait(None).await;
            manager.shutdown_and_join().await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn denied_h1_upgrade_publishes_non_switching_local_response() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(DeniedUpgradeFactory {
            calls: Arc::clone(&calls),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));

        client
            .write_all(
                b"GET http://example.test/socket HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let response = read_http_head(&mut client).await;
        assert!(
            response.starts_with(b"HTTP/1.1 403 "),
            "denied Upgrade response was not published: {}",
            String::from_utf8_lossy(&response)
        );
        assert!(!response.starts_with(b"HTTP/1.1 101 "));
        let mut body = [0_u8; 16];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"6\r\nserved\r\n0\r\n\r\n");

        client
            .write_all(b"GET http://example.test/socket HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        let ordinary = read_http_head(&mut client).await;
        assert!(ordinary.starts_with(b"HTTP/1.1 403 "));
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"6\r\nserved\r\n0\r\n\r\n");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        client.shutdown().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("denied Upgrade connection remained active")
            .expect("listener handler task panicked");
        assert!(result.is_ok());
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn upgrade_admission_failure_publishes_service_unavailable_head_before_eof() {
        let factory = upgrade_forward_factory();
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        upgrade_runtime
            .try_spawn_handshake(
                UpgradeAdmissionPlan::from_checked_parts(
                    PlanBinding::from_bytes([9; 32]),
                    UpgradePolicy::WebSocket,
                    None,
                    Duration::from_secs(30),
                )
                .unwrap(),
                ForwardingCancellation::new(),
                |_| std::future::pending::<()>(),
            )
            .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));

        client
            .write_all(
                b"GET http://127.0.0.1:9/socket HTTP/1.1\r\nHost: 127.0.0.1:9\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("upgrade admission failure response remained active")
            .unwrap();
        assert!(
            wire.starts_with(b"HTTP/1.1 503 ") && wire.windows(4).any(|bytes| bytes == b"\r\n\r\n"),
            "upgrade admission failure lost its response head before EOF: {}",
            String::from_utf8_lossy(&wire)
        );
        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("shared handler retained the failed upgrade connection")
            .expect("shared handler task panicked");
        assert!(result.is_ok());
        tokio::time::timeout(
            Duration::from_secs(2),
            upgrade_runtime.shutdown_and_wait(Some(Instant::now())),
        )
        .await
        .expect("saturated upgrade runtime did not shut down");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn late_upgrade_failure_publishes_bad_gateway_head_before_eof() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let request = read_http_head(&mut stream).await;
            assert!(
                request.starts_with(b"GET /socket HTTP/1.1\r\n"),
                "origin received an unexpected request: {}",
                String::from_utf8_lossy(&request)
            );
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            upgrade_forward_factory(),
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));

        client
            .write_all(
                format!(
                    "GET http://{origin_address}/socket HTTP/1.1\r\nHost: {origin_address}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("late upgrade failure response remained active")
            .unwrap();
        assert!(
            wire.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n")
                && wire.windows(4).any(|bytes| bytes == b"\r\n\r\n"),
            "late upgrade failure lost its response head before EOF: {}",
            String::from_utf8_lossy(&wire)
        );
        assert!(wire.ends_with(b"upstream failed\n"));

        tokio::time::timeout(Duration::from_secs(2), origin_task)
            .await
            .expect("origin task remained active")
            .expect("origin task panicked");
        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("shared handler retained the failed upgrade connection")
            .expect("shared handler task panicked");
        assert!(result.is_ok());
        tokio::time::timeout(
            Duration::from_secs(2),
            upgrade_runtime.shutdown_and_wait(None),
        )
        .await
        .expect("upgrade runtime retained the failed handshake");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn upgrade_ticket_claim_failure_publishes_bad_request_head_before_eof() {
        let calls = Arc::new(AtomicUsize::new(0));
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let request_header_timeout = config.limits().request_header_timeout();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (handoff_tx, _handoff_rx) = mpsc::channel(1);
        let service = RequestService {
            services: SharedHttpServices {
                http_bearer_admission: disabled_http_bearer_admission(),
                factory: Arc::new(DeniedUpgradeFactory {
                    calls: Arc::clone(&calls),
                }),
                upgrade_runtime: Arc::clone(&upgrade_runtime),
                connect_mitm_tls: None,
            },
            authority: Arc::new(ConnectionAuthority::ExplicitHttp),
            projection: local_projection(),
            identity: BoundIdentity::from_context_for_test(Arc::new(
                access_identity::IdentityContext::Disabled,
            )),
            execution_context: None,
            listener_transport: ListenerTransport::Tcp,
            config,
            connect_policy: Http1ConnectPolicy::Deny,
            protocol: HttpProtocol::Http1,
            validation: Some(IngressValidationControl::missing_ticket_for_test()),
            close: Arc::new(ConnectionClose::default()),
            shutdown: ConnectionShutdown::test(shutdown_rx),
            handoff_tx,
            authentication_permits: None,
        };
        let (mut client, server) = tokio::io::duplex(4_096);
        let server_task = tokio::spawn(async move {
            let _ = http1_server_builder(request_header_timeout)
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades()
                .await;
        });
        client
            .write_all(
                b"GET /socket HTTP/1.1\r\nHost: example.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("claim-failure response remained active")
            .unwrap();
        assert!(
            wire.starts_with(b"HTTP/1.1 400 ") && wire.windows(4).any(|bytes| bytes == b"\r\n\r\n"),
            "claim failure lost its response head before EOF: {}",
            String::from_utf8_lossy(&wire)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        server_task.await.unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn access_flow_committed_websocket_is_terminated_by_identity_retirement() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let request = read_http_head(&mut stream).await;
            assert!(request.starts_with(b"GET /socket HTTP/1.1\r\n"));
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )
                .await
                .unwrap();
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).await.unwrap();
            trailing
        });

        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(30)))
                .unwrap();
        let service = crate::HttpAccessFlowService::new(
            crate::ListenerTlsAcceptors::new(None, None, None, None),
            disabled_http_bearer_admission(),
            upgrade_forward_factory(),
            Arc::clone(&upgrade_runtime),
        );
        let retirement = ForwardingCancellation::new();
        let (mut client, server) = tokio::io::duplex(8_192);
        let destination =
            AccessFlowDestination::new(Ipv4Addr::LOCALHOST, origin_address.port()).unwrap();
        AccessFlowPreface::new(
            destination,
            access_identity::IdentityPresentation::Bearer(
                SensitiveBearer::new(TEST_IDENTITY_BEARER).unwrap(),
            ),
            None,
        )
        .write_to(&mut client)
        .await
        .unwrap();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            access_flow::AccessFlowPortPolicy::only([std::num::NonZeroU16::new(
                origin_address.port(),
            )
            .unwrap()])
            .unwrap(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                access_flow::AccessFlowIngressOrigin::LocalWorkstation,
            ),
            Instant::now() + Duration::from_secs(1),
            &ForwardingCancellation::new(),
            &LifetimeAccessFlowAdmission {
                identity: authenticated_test_identity().await,
                lifetime: retirement.clone(),
            },
        )
        .await
        .unwrap();
        let service_task = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        client
            .write_all(
                format!(
                    "GET /socket HTTP/1.1\r\nHost: {origin_address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let response = read_http_head(&mut client).await;
        assert!(
            response.starts_with(b"HTTP/1.1 101 "),
            "WebSocket did not commit: {}",
            String::from_utf8_lossy(&response)
        );
        retirement.cancel();
        let mut trailing = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut trailing))
            .await
            .expect("retired WebSocket remained connected")
            .unwrap();
        assert_eq!(trailing, [] as [u8; 0]);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), service_task)
                .await
                .expect("retired Access Flow service remained active")
                .unwrap()
                .unwrap(),
            crate::HttpAccessConnectionOutcome::Cancelled
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), origin_task)
                .await
                .expect("retired WebSocket origin remained active")
                .unwrap(),
            [] as [u8; 0]
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn closing_empty_and_head_responses_publish_head_before_eof() {
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(ClosingLocalFactory {
            calls: Arc::clone(&calls),
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();

        for (method, path, expected_status) in [("GET", "empty", 204), ("HEAD", "head", 200)] {
            let handler = SharedConnectionHandler::new(
                disabled_http_bearer_admission(),
                Arc::clone(&factory),
                Arc::clone(&upgrade_runtime),
                None,
                None,
                None,
                None,
            );
            let (mut client, socket) = socket_pair().await;
            let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let handler_task = tokio::spawn(handler.serve(
                config.clone(),
                socket,
                ConnectionShutdown::test(shutdown_rx),
            ));
            client
                .write_all(
                    format!(
                        "{method} http://example.test/{path} HTTP/1.1\r\nHost: example.test\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
                .await
                .expect("closing bodyless response did not reach EOF")
                .unwrap();
            assert!(
                response.starts_with(format!("HTTP/1.1 {expected_status} ").as_bytes()),
                "closing bodyless response lost its head: {}",
                String::from_utf8_lossy(&response)
            );
            assert!(!response.windows(10).any(|window| window == b"suppressed"));
            let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("closing bodyless connection remained active")
                .expect("listener handler task panicked");
            assert!(result.is_ok());
        }

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn obs_text_around_upgrade_fails_closed_before_downstream_switching() {
        let (mut client, _connector, _shutdown, task, upgrade_runtime, manager, calls, _directory) =
            start_tunnel_server(Duration::from_secs(2), false).await;
        client
            .write_all(
                b"GET /socket HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n X-Obs-Fold: rejected\r\n\r\n",
            )
            .await
            .unwrap();

        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .expect("obs-folded upgrade request did not close the connection")
            .unwrap();
        assert!(
            !response.starts_with(b"HTTP/1.1 101 "),
            "obs-folded request published a switching response: {}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("obs-folded upgrade request remained active")
            .expect("listener handler task panicked");
        assert!(result.is_ok());
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn h2_request_task_panic_escalates_through_listener_supervision() {
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            Arc::new(H2PanicFactory),
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let (mut sender, connection) = builder.handshake(TokioIo::new(client)).await.unwrap();
        let connection_task = tokio::spawn(connection);
        let request = Request::builder()
            .method("GET")
            .uri("http://example.test/panic")
            .body(TestBody::empty())
            .unwrap();
        let _ = sender.send_request(request).await;

        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("H2 task panic did not terminate listener ownership")
            .expect("listener handler task panicked");
        assert!(matches!(
            result,
            Err(ConnectionHandlerError::Internal(
                RuntimeError::ServiceFailure
            ))
        ));
        connection_task.abort();
        let _ = connection_task.await;
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn h2_client_eof_remains_connection_local() {
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            Arc::new(H2PanicFactory),
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            http_access_types::HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handler_task =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let (sender, connection) = builder
            .handshake::<_, TestBody>(TokioIo::new(client))
            .await
            .unwrap();
        drop(sender);
        drop(connection);

        let result = tokio::time::timeout(Duration::from_secs(2), handler_task)
            .await
            .expect("H2 client EOF did not release listener ownership")
            .expect("listener handler task panicked");
        assert!(result.is_ok());
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_disposition_failure_prevents_handoff_and_success_publication() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, _ca_chain) = generated_acceptor(&directory);
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(TunnelFactory {
            calls: Arc::clone(&calls),
            panic_inner: false,
            inner_barrier: None,
            expected_execution_context: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (handoff_tx, mut handoff_rx) = mpsc::channel(1);
        let mut ticket = Some(IngressValidationControl::ticket_for_test(
            crate::http1::IngressRequestKind::Connect,
        ));
        ticket.as_ref().unwrap().invalidate_for_test();
        let request = Request::builder()
            .method("CONNECT")
            .version(Version::HTTP_11)
            .uri("example.test:443")
            .header("host", "example.test:443")
            .body(TestBody::empty())
            .unwrap();
        let handled = dispatch_connect_request(
            ConnectDispatch {
                services: SharedHttpServices {
                    http_bearer_admission: disabled_http_bearer_admission(),
                    factory,
                    upgrade_runtime: Arc::clone(&upgrade_runtime),
                    connect_mitm_tls: Some(acceptor),
                },
                authority: Arc::new(ConnectionAuthority::ExplicitHttp),
                projection: local_projection(),
                identity: BoundIdentity::from_context_for_test(Arc::new(
                    access_identity::IdentityContext::Disabled,
                )),
                execution_context: None,
                listener_connect_denied: false,
                config: tunnel_config(Duration::from_secs(2)),
                shutdown: ConnectionShutdown::test(shutdown_rx),
                handoff_tx,
                identity_deadline: None,
                authentication_permits: None,
                connect_tls_preparation_gate: None,
            },
            request,
            &mut ticket,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(handoff_rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_identity_retirement_during_tls_preparation_returns_503_without_handoff() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, _ca_chain) = generated_acceptor(&directory);
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(TunnelFactory {
            calls: Arc::clone(&calls),
            panic_inner: false,
            inner_barrier: None,
            expected_execution_context: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (handoff_tx, mut handoff_rx) = mpsc::channel(1);
        let retirement = ForwardingCancellation::new();
        let identity = BoundIdentity {
            context: Arc::new(IdentityContext::Authenticated(
                authenticated_test_identity().await,
            )),
            lifetime: HttpIdentityLifetime::from_retirement_for_test(Arc::new(retirement.clone())),
            direct_evidence: None,
            identity_provenance: crate::HttpIdentityProvenance::default(),
        };
        let gate = ConnectTlsPreparationGate {
            entered: Arc::new(tokio::sync::Barrier::new(2)),
            release: Arc::new(Notify::new()),
        };
        let entered = Arc::clone(&gate.entered);
        let task_upgrade_runtime = Arc::clone(&upgrade_runtime);
        let task = tokio::spawn(async move {
            dispatch_connect_request(
                ConnectDispatch {
                    services: SharedHttpServices {
                        http_bearer_admission: disabled_http_bearer_admission(),
                        factory,
                        upgrade_runtime: task_upgrade_runtime,
                        connect_mitm_tls: Some(acceptor),
                    },
                    authority: Arc::new(ConnectionAuthority::ExplicitHttp),
                    projection: local_projection(),
                    identity,
                    execution_context: None,
                    listener_connect_denied: false,
                    config: tunnel_config(Duration::from_secs(2)),
                    shutdown: ConnectionShutdown::test(shutdown_rx),
                    handoff_tx,
                    identity_deadline: None,
                    authentication_permits: None,
                    connect_tls_preparation_gate: Some(gate),
                },
                Request::builder()
                    .method("CONNECT")
                    .version(Version::HTTP_11)
                    .uri("example.test:443")
                    .header("host", "example.test:443")
                    .body(TestBody::empty())
                    .unwrap(),
                &mut None,
            )
            .await
        });

        entered.wait().await;
        retirement.cancel();
        let handled = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("identity retirement interrupts CONNECT TLS preparation")
            .unwrap();
        assert_identity_failure_body(
            handled,
            StatusCode::SERVICE_UNAVAILABLE,
            b"service unavailable\n",
            true,
        )
        .await;
        assert!(handoff_rx.try_recv().is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cancelled_connect_plan_still_publishes_success_head_before_eof() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor, _ca_chain) = generated_acceptor(&directory);
        let calls = Arc::new(AtomicUsize::new(0));
        let factory: Arc<dyn StandaloneRequestFactory> = Arc::new(TunnelFactory {
            calls: Arc::clone(&calls),
            panic_inner: false,
            inner_barrier: None,
            expected_execution_context: None,
        });
        let upgrade_runtime =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        let config = tunnel_config(Duration::from_secs(2));
        let request_header_timeout = config.limits().request_header_timeout();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let shutdown = ConnectionShutdown::test(shutdown_rx);
        let (handoff_tx, mut handoff_rx) = mpsc::channel(1);
        let services = SharedHttpServices {
            http_bearer_admission: disabled_http_bearer_admission(),
            factory,
            upgrade_runtime: Arc::clone(&upgrade_runtime),
            connect_mitm_tls: Some(acceptor),
        };
        let (handled_tx, handled_rx) = tokio::sync::oneshot::channel();
        let handled_tx = Arc::new(std::sync::Mutex::new(Some(handled_tx)));
        let (response_tx, response_rx) = tokio::sync::oneshot::channel();
        let response_rx = Arc::new(std::sync::Mutex::new(Some(response_rx)));
        let (mut client, server) = tokio::io::duplex(8_192);
        let server_task = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let services = services.clone();
                let config = config.clone();
                let shutdown = shutdown.clone();
                let handoff_tx = handoff_tx.clone();
                let handled_tx = Arc::clone(&handled_tx);
                let response = response_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("CONNECT test publishes one response");
                async move {
                    let mut ticket = None;
                    let handled = dispatch_connect_request(
                        ConnectDispatch {
                            services,
                            authority: Arc::new(ConnectionAuthority::ExplicitHttp),
                            projection: local_projection(),
                            identity: BoundIdentity::from_context_for_test(Arc::new(
                                access_identity::IdentityContext::Disabled,
                            )),
                            execution_context: None,
                            listener_connect_denied: false,
                            config,
                            shutdown,
                            handoff_tx,
                            identity_deadline: None,
                            authentication_permits: None,
                            connect_tls_preparation_gate: None,
                        },
                        request,
                        &mut ticket,
                    )
                    .await;
                    assert!(
                        handled_tx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take()
                            .expect("CONNECT test reports one handled response")
                            .send(handled)
                            .is_ok()
                    );
                    Ok::<_, std::convert::Infallible>(response.await.unwrap())
                }
            });
            let _ = http1_server_builder(request_header_timeout)
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades()
                .await;
        });
        let client_task = tokio::spawn(async move {
            client
                .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
                .await
                .unwrap();
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).await.unwrap();
            wire
        });

        let handled = handled_rx.await.unwrap();
        assert_eq!(handled.response.status(), StatusCode::OK);
        let Some(ConnectionHandoff::Connect(plan)) = handoff_rx.recv().await else {
            panic!("successful CONNECT did not enqueue its tunnel plan");
        };
        drop(plan);
        assert!(response_tx.send(handled.response).is_ok());

        let wire = tokio::time::timeout(Duration::from_secs(2), client_task)
            .await
            .expect("CONNECT publication remained active")
            .unwrap();
        assert!(
            wire.starts_with(b"HTTP/1.1 200 ") && wire.windows(4).any(|bytes| bytes == b"\r\n\r\n"),
            "CONNECT success head was lost before EOF: {}",
            String::from_utf8_lossy(&wire)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        server_task.await.unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
        manager.shutdown_and_join().await;
    }

    #[test]
    fn raw_h1_upgrade_classification_matches_validation_contract() {
        let ordinary = Request::builder().body(TestBody::empty()).unwrap();
        assert_eq!(
            observed_request_disposition(&ordinary),
            Some(crate::http1::IngressRequestKind::Ordinary)
        );
        let upgrade = Request::builder()
            .version(Version::HTTP_11)
            .header(CONNECTION, "keep-alive, Upgrade")
            .header(UPGRADE, "websocket")
            .body(TestBody::empty())
            .unwrap();
        assert_eq!(
            observed_request_disposition(&upgrade),
            Some(crate::http1::IngressRequestKind::Upgrade)
        );
    }

    #[tokio::test]
    async fn internal_upgrade_failure_marks_the_connection_for_listener_escalation() {
        let close = ConnectionClose::default();
        let handled =
            upgrade_failure_response(HttpUpgradeError::Internal, HttpVersion::Http11, &close);

        assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(handled.close_connection);
        tokio::time::timeout(Duration::from_secs(1), close.notified())
            .await
            .expect("internal upgrade failure did not notify the connection owner");
        assert!(close.is_internal_failure());
    }

    #[test]
    fn quota_subject_upgrade_denial_returns_429_with_fixed_retry_after() {
        let denial = crate::UpgradeAdmissionDenial::new(
            crate::UpgradeAdmissionStage::Upgrade,
            crate::UpgradeLimitingResource::ActiveUpgrades,
            crate::UpgradeResourceScope::QuotaSubject,
            1,
            1,
            1,
            crate::UpgradeResourceUnit::Upgrades,
        );
        let handled = upgrade_failure_response(
            HttpUpgradeError::ResourceDenied(denial),
            HttpVersion::Http11,
            &ConnectionClose::default(),
        );
        assert_eq!(handled.response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(handled.response.headers().get(RETRY_AFTER).unwrap(), "1");
        assert_eq!(handled.response.headers()[CACHE_CONTROL], "no-store");
    }

    #[test]
    fn h2_connect_is_denied_independently_of_h1_connect_policy() {
        assert!(listener_connect_denied(
            &http::Method::CONNECT,
            HttpProtocol::Http2,
            Http1ConnectPolicy::Mitm,
        ));
        assert!(!listener_connect_denied(
            &http::Method::GET,
            HttpProtocol::Http2,
            Http1ConnectPolicy::Deny,
        ));
    }
}

#[cfg(test)]
mod response_capacity_status_tests {
    use super::*;

    #[test]
    fn held_response_capacity_preserves_status_without_upstream_failure() {
        for (cause, status) in [
            (
                crate::BodyStorageChargeError::GlobalCapacityExceeded,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                crate::BodyStorageChargeError::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                crate::BodyStorageChargeError::RequestCapacityExceeded,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
                StatusCode::TOO_MANY_REQUESTS,
            ),
        ] {
            assert_eq!(
                response_processing_failure_status(RuntimeError::BodyStorageCharge(cause)),
                status
            );
        }
        assert_eq!(
            response_processing_failure_status(RuntimeError::ServiceFailure),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
