//! Runtime-owned managed forwarding orchestration.

use std::sync::atomic::AtomicU16;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use credential_core::{ManagedCredentialRedeemer, ManagedLeaseAuthority, ManagedStreamLeaseGrant};
use http_access_types::{
    AllowedForwardingRouteSet, AllowedForwardingRoutes, DecisionReason, DecisionReasonCategory,
    ForwardingPlan, HeaderField, HttpProtocolSet, Route, StableId, TerminalAuditResult,
    TransportSecurity, UpgradePolicy,
};

use crate::forwarding_executor::{
    ConnectedForwardingExecution, ForwardingCredentialPublication, connect_timeout_cause,
    execute_connected, finish_early_terminal, local_failure_response, map_network_error,
    map_runtime_error, map_tls_error, prepare_forwarding_request, with_deadline,
};
use crate::forwarding_network::ManagedNetworkConnector;
use crate::forwarding_request::ForwardingRequestExchange;
use crate::forwarding_resources::SharedForwardingObservation;
use crate::forwarding_tls::ForwardingTlsActivator;
use crate::managed_session::{ManagedLeaseFailure, ManagedLeaseMonitor, ManagedSessionAbort};
use crate::{
    BodyChunk, BoxFuture, DurableAuditSink, ForwardingAdmission, ForwardingCancellation,
    ForwardingDownstreamAbort, ForwardingError, ForwardingLoopMarker, ForwardingObservation,
    ForwardingResponse, ForwardingRetention, ForwardingTerminal, ForwardingTerminalOutcome,
    ForwardingTerminalOwner, ManagedExpiryAuthority, RuntimeError, RuntimeRequest, RuntimeTrailers,
    ValidatedManagedPlan,
};

const GENERIC_MANAGED_FAILURE: DecisionReason =
    DecisionReason::new(DecisionReasonCategory::Transport, 1);
const MANAGED_CANCELLATION: DecisionReason =
    DecisionReason::new(DecisionReasonCategory::Transport, 2);

/// Mandatory managed forwarding admission acquired only after durable started audit.
pub trait ManagedForwardingAdmission: Send + Sync {
    /// Acquires one plan-bound response and stream admission owner.
    fn acquire<'a>(
        &'a self,
        plan: &'a ForwardingPlan,
    ) -> BoxFuture<'a, Result<ForwardingAdmission, RuntimeError>>;
}

/// Bounded neutral services consumed by one managed execution.
pub struct ManagedForwardingServices {
    event_id: StableId,
    audit_sink: Arc<dyn DurableAuditSink>,
    admission: Arc<dyn ManagedForwardingAdmission>,
    expiry: Arc<dyn ManagedExpiryAuthority>,
    redeemer: Arc<dyn ManagedCredentialRedeemer>,
    initial_lease: ManagedStreamLeaseGrant,
    lease_authority: Arc<dyn ManagedLeaseAuthority>,
}

impl ManagedForwardingServices {
    /// Creates the exact durable, admission, redemption, and lease service bundle.
    #[must_use]
    pub fn new(
        event_id: StableId,
        audit_sink: Arc<dyn DurableAuditSink>,
        admission: Arc<dyn ManagedForwardingAdmission>,
        expiry: Arc<dyn ManagedExpiryAuthority>,
        redeemer: Arc<dyn ManagedCredentialRedeemer>,
        initial_lease: ManagedStreamLeaseGrant,
        lease_authority: Arc<dyn ManagedLeaseAuthority>,
    ) -> Self {
        Self {
            event_id,
            audit_sink,
            admission,
            expiry,
            redeemer,
            initial_lease,
            lease_authority,
        }
    }
}

/// Product-neutral lifetime resources consumed by one managed execution.
pub struct ManagedForwardingResources {
    observation: Option<Box<dyn ForwardingObservation>>,
    retention: Box<dyn Send>,
    cancellation: ForwardingCancellation,
    downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    loop_marker: Option<HeaderField>,
}

impl ManagedForwardingResources {
    /// Creates one consuming managed exchange lifetime bundle.
    #[must_use]
    pub fn new<T>(
        observation: Option<Box<dyn ForwardingObservation>>,
        retention: T,
        cancellation: ForwardingCancellation,
        downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
        loop_marker: Option<HeaderField>,
    ) -> Self
    where
        T: Send + 'static,
    {
        Self {
            observation,
            retention: Box::new(retention),
            cancellation,
            downstream_abort,
            loop_marker,
        }
    }
}

/// Sole production executor for one validated managed request.
pub struct ManagedForwardingExecutor;

impl ManagedForwardingExecutor {
    /// Executes one direct managed request through durable audit, admission,
    /// single-pin transport, authenticated TLS, atomic credential redemption,
    /// lease claim, and the shared forwarding path.
    ///
    /// # Errors
    ///
    /// Returns sanitized binding, audit, admission, network, TLS, credential,
    /// lease, HTTP, cancellation, deadline, upgrade, and resource failures.
    #[allow(clippy::large_futures, clippy::too_many_lines)]
    pub async fn execute(
        plan: ValidatedManagedPlan,
        request: RuntimeRequest,
        services: ManagedForwardingServices,
        resources: ManagedForwardingResources,
    ) -> Result<ForwardingResponse, ForwardingError> {
        let ManagedForwardingResources {
            observation,
            retention,
            cancellation,
            downstream_abort,
            loop_marker,
        } = resources;
        let shared_observation = observation.map(SharedForwardingObservation::new);
        let execution_observation = shared_observation.clone();
        let result = async {
            plan.validate_request(&request).map_err(map_runtime_error)?;
            if !matches!(
                plan.plan.route(),
                Route::Direct {
                    target: http_access_types::DirectConnectTarget::Origin
                }
            ) || !matches!(plan.plan.origin_security(), TransportSecurity::Tls(_))
                || !managed_upgrade_is_supported(plan.plan.upgrade())
            {
                return Err(ForwardingError::Binding);
            }

            let clock = plan.request_clock();
            let absolute_deadline = plan.absolute_deadline();
            let plan_arc = plan.forwarding_plan_arc();
            let ManagedForwardingServices {
                event_id,
                audit_sink,
                admission,
                expiry,
                redeemer,
                initial_lease,
                lease_authority,
            } = services;
            if initial_lease.remaining_lifetime_millis() > plan.maximum_lease_millis
                || initial_lease.expires_at_unix_millis() > plan.expires_at_unix_millis
            {
                return Err(ForwardingError::Binding);
            }

            let acceptance = plan
                .commit_audit(event_id, &request, expiry.as_ref(), audit_sink)
                .await
                .map_err(map_runtime_error)?;
            let mut permit = Some(
                plan.accept_audit_receipt(&request, acceptance, expiry.as_ref())
                    .map_err(map_runtime_error)?,
            );

            let prepared = async {
                let retention = ForwardingRetention::new(&plan_arc, retention);
                let loop_marker = loop_marker
                    .map(|field| ForwardingLoopMarker::new(&plan_arc, field))
                    .transpose()
                    .map_err(map_runtime_error)?;
                let acquired = with_deadline(
                    &cancellation,
                    Arc::clone(&clock),
                    absolute_deadline,
                    crate::HttpTerminalCause::RequestTimeout,
                    async {
                        admission
                            .acquire(&plan_arc)
                            .await
                            .map_err(map_runtime_error)
                    },
                )
                .await?;
                let request = prepare_forwarding_request(
                    ManagedExchange {
                        plan: Arc::clone(&plan_arc),
                        request,
                    },
                    &plan_arc,
                    execution_observation.as_ref(),
                    &acquired,
                    &retention,
                    crate::forwarding_executor::ForwardingRequestPreparationResources {
                        loop_marker,
                        upgrade_handshake: None,
                        publication_owner: None,
                    },
                )?;
                let network = ManagedNetworkConnector::system(plan.network_policy());
                let transport_deadline = plan
                    .stage_deadline_millis(crate::ExecutionStage::Connect)
                    .map_err(map_runtime_error)?;
                let TransportSecurity::Tls(origin_tls) = plan_arc.origin_security() else {
                    return Err(ForwardingError::Binding);
                };
                let protocols = HttpProtocolSet::new(vec![plan_arc.origin_protocol()])
                    .map_err(|_| ForwardingError::Binding)?;
                let allowed_routes = AllowedForwardingRoutes::new(
                    plan_arc.snapshot_identity().clone(),
                    Route::direct_origin(),
                    AllowedForwardingRouteSet::new(Vec::new(), Vec::new()),
                )
                .map_err(|_| ForwardingError::Binding)?;
                let tls_activator = ForwardingTlsActivator::new(plan.snapshot_lease());
                tls_activator
                    .activate_configuration(
                        &protocols,
                        origin_tls.trust(),
                        &allowed_routes,
                        &cancellation,
                    )
                    .map_err(map_tls_error)?;
                let tls = tls_activator
                    .activate_plan(&plan_arc, &cancellation)
                    .map_err(map_tls_error)?;
                let pinned = network
                    .resolve_and_pin(
                        plan_arc.origin(),
                        Arc::clone(&clock),
                        transport_deadline,
                        &cancellation,
                    )
                    .await
                    .map_err(map_network_error)?;
                let connected = network.connect(pinned).await.map_err(map_network_error)?;
                let (stream, selected_peer, canonical_url, connected_policy) =
                    connected.into_parts();
                if canonical_url != plan_arc.origin().as_str()
                    || !Arc::ptr_eq(&connected_policy, &plan.network_policy())
                {
                    return Err(ForwardingError::Binding);
                }
                let stream = stream.into_std().map_err(|_| ForwardingError::Network)?;
                let abort_socket = stream.try_clone().map_err(|_| ForwardingError::Network)?;
                let stream = tokio::net::TcpStream::from_std(stream)
                    .map_err(|_| ForwardingError::Network)?;
                let managed_tls = with_deadline(
                    &cancellation,
                    Arc::clone(&clock),
                    transport_deadline,
                    connect_timeout_cause(transport_deadline, absolute_deadline),
                    async {
                        tls.connect_managed_origin(stream, &cancellation)
                            .await
                            .map_err(map_tls_error)
                    },
                )
                .await?;
                let credentials = with_deadline(
                    &cancellation,
                    Arc::clone(&clock),
                    absolute_deadline,
                    crate::HttpTerminalCause::RequestTimeout,
                    async {
                        permit
                            .as_ref()
                            .ok_or(ForwardingError::Binding)?
                            .redeem_transport_credentials(
                                &plan,
                                expiry.as_ref(),
                                redeemer.as_ref(),
                                selected_peer,
                                managed_tls.evidence.authenticated_name,
                                managed_tls.evidence.tls_version,
                                managed_tls.evidence.negotiated_alpn,
                                managed_tls.evidence.leaf_spki_sha256,
                            )
                            .await
                            .map_err(map_runtime_error)
                    },
                )
                .await?;
                Ok::<_, ForwardingError>((
                    acquired,
                    managed_tls.stream,
                    credentials,
                    retention,
                    request,
                    abort_socket,
                ))
            }
            .await;
            let (acquired, tls_stream, credentials, retention, request, abort_socket) =
                match prepared {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        observe_local_failure(execution_observation.as_ref(), error);
                        finish_permit_failure(
                            permit.take().ok_or(ForwardingError::Binding)?,
                            error,
                        )
                        .await;
                        return Err(error);
                    }
                };

            let monitor = match with_deadline(
                &cancellation,
                Arc::clone(&clock),
                absolute_deadline,
                crate::HttpTerminalCause::RequestTimeout,
                async {
                    ManagedLeaseMonitor::claim_and_start(
                        initial_lease,
                        lease_authority,
                        Arc::clone(&clock),
                        Box::new(ManagedSocketAbort(abort_socket)),
                    )
                    .await
                    .map_err(map_lease_failure)
                },
            )
            .await
            {
                Ok(monitor) => monitor,
                Err(error) => {
                    drop(tls_stream);
                    observe_local_failure(execution_observation.as_ref(), error);
                    finish_permit_failure(permit.take().ok_or(ForwardingError::Binding)?, error)
                        .await;
                    return Err(error);
                }
            };
            let lease_slot = Arc::new(Mutex::new(Some(monitor)));
            let mut terminal = Some(ForwardingTerminalOwner::new(ManagedAuditTerminal {
                permit,
                lease: Arc::clone(&lease_slot),
            }));
            let early_failure_observation = execution_observation.clone();

            let execution = async {
                let handshake_deadline = plan
                    .stage_deadline_millis(crate::ExecutionStage::Connect)
                    .map_err(map_runtime_error)?;
                execute_connected(ConnectedForwardingExecution::new(
                    tls_stream,
                    request,
                    Arc::clone(&plan_arc),
                    execution_observation,
                    acquired,
                    retention,
                    cancellation.clone(),
                    terminal.take().ok_or(ForwardingError::Binding)?,
                    Some(ForwardingCredentialPublication::Managed(credentials)),
                    None,
                    downstream_abort,
                    None,
                    Arc::clone(&clock),
                    absolute_deadline,
                    handshake_deadline,
                    Arc::new(AtomicU16::new(0)),
                    None,
                    None,
                ))
                .await
                .map(|outcome| match outcome {
                    crate::forwarding_executor::ForwardingExecutionOutcome::Response(response) => {
                        response
                    }
                    crate::forwarding_executor::ForwardingExecutionOutcome::Synthetic {
                        ..
                    } => {
                        unreachable!("managed forwarding has no request-stream attachment")
                    }
                })
            }
            .await;

            match execution {
                Ok(outcome) => Ok(outcome),
                Err(error) => {
                    finish_early_terminal(
                        &mut terminal,
                        early_failure_observation.as_ref(),
                        error,
                        clock,
                    )
                    .await;
                    Err(error)
                }
            }
        }
        .await;
        if let Err(error) = result.as_ref() {
            observe_local_failure(shared_observation.as_ref(), *error);
        }
        result
    }
}

fn observe_local_failure(
    observation: Option<&SharedForwardingObservation>,
    error: ForwardingError,
) {
    if let Some(observation) = observation {
        observation.observe_local_response_once(&local_failure_response(error));
        if error == ForwardingError::Cancelled {
            observation.delivery_complete(
                crate::forwarding_resources::ForwardingDeliveryOutcome::DownstreamCancelled,
            );
        }
    }
}

const fn managed_upgrade_is_supported(upgrade: &UpgradePolicy) -> bool {
    matches!(upgrade, UpgradePolicy::Deny)
}

async fn finish_permit_failure(permit: crate::CredentialRedemptionPermit, error: ForwardingError) {
    let result = if error == ForwardingError::Cancelled {
        TerminalAuditResult::Cancelled {
            reason: MANAGED_CANCELLATION,
        }
    } else {
        TerminalAuditResult::Failed {
            reason: GENERIC_MANAGED_FAILURE,
        }
    };
    let _ = permit.commit_terminal(result).await;
}

struct ManagedExchange {
    plan: Arc<ForwardingPlan>,
    request: RuntimeRequest,
}

impl ForwardingRequestExchange for ManagedExchange {
    fn plan(&self) -> &ForwardingPlan {
        &self.plan
    }

    fn facts(&self) -> &crate::InterceptedRequestFacts {
        self.request.facts()
    }

    fn poll_body_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        self.request.poll_body_chunk(context)
    }

    fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        self.request.poll_trailers(context)
    }
}

type LeaseSlot = Arc<Mutex<Option<ManagedLeaseMonitor>>>;

struct ManagedAuditTerminal {
    permit: Option<crate::CredentialRedemptionPermit>,
    lease: LeaseSlot,
}

impl ForwardingTerminal for ManagedAuditTerminal {
    fn finish(
        &mut self,
        outcome: ForwardingTerminalOutcome,
    ) -> BoxFuture<'static, Result<(), RuntimeError>> {
        let Some(permit) = self.permit.take() else {
            return Box::pin(std::future::ready(Err(RuntimeError::InvalidInput)));
        };
        let monitor = self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Box::pin(async move {
            let lease_failure = match monitor {
                Some(monitor) => monitor.terminate_and_join().await.err(),
                None => None,
            };
            let result = terminal_audit_result(outcome, lease_failure);
            permit.commit_terminal(result).await.map(|_| ())
        })
    }

    fn abandon(&mut self) {
        self.lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        self.permit.take();
    }
}

fn terminal_audit_result(
    outcome: ForwardingTerminalOutcome,
    lease_failure: Option<ManagedLeaseFailure>,
) -> TerminalAuditResult {
    if let Some(failure) = lease_failure {
        return TerminalAuditResult::Failed {
            reason: lease_failure_reason(failure),
        };
    }
    match outcome {
        ForwardingTerminalOutcome::Completed => TerminalAuditResult::Completed,
        ForwardingTerminalOutcome::Failed => TerminalAuditResult::Failed {
            reason: GENERIC_MANAGED_FAILURE,
        },
        ForwardingTerminalOutcome::Cancelled => TerminalAuditResult::Cancelled {
            reason: MANAGED_CANCELLATION,
        },
    }
}

fn lease_failure_reason(failure: ManagedLeaseFailure) -> DecisionReason {
    match failure {
        ManagedLeaseFailure::InvalidClaim => {
            DecisionReason::new(DecisionReasonCategory::Expired, 1)
        }
        ManagedLeaseFailure::Expired => DecisionReason::new(DecisionReasonCategory::Expired, 2),
        ManagedLeaseFailure::Revoked => DecisionReason::new(DecisionReasonCategory::Expired, 3),
        ManagedLeaseFailure::InvalidRenewal => {
            DecisionReason::new(DecisionReasonCategory::Expired, 4)
        }
        ManagedLeaseFailure::AuthorityFailure => {
            DecisionReason::new(DecisionReasonCategory::ProviderFailure, 1)
        }
        ManagedLeaseFailure::AuthorityTimeout => {
            DecisionReason::new(DecisionReasonCategory::ProviderFailure, 2)
        }
    }
}

fn map_lease_failure(failure: ManagedLeaseFailure) -> ForwardingError {
    match failure {
        ManagedLeaseFailure::Expired
        | ManagedLeaseFailure::Revoked
        | ManagedLeaseFailure::InvalidClaim
        | ManagedLeaseFailure::InvalidRenewal => ForwardingError::Credential,
        ManagedLeaseFailure::AuthorityFailure | ManagedLeaseFailure::AuthorityTimeout => {
            ForwardingError::Credential
        }
    }
}

struct ManagedSocketAbort(std::net::TcpStream);

impl ManagedSessionAbort for ManagedSocketAbort {
    fn abort(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use http_access_types::{UpgradePolicy, UpgradeProtocol};

    use super::managed_upgrade_is_supported;

    #[test]
    fn managed_executor_rejects_upgrades_without_listener_handshake_authority() {
        assert!(managed_upgrade_is_supported(&UpgradePolicy::Deny));
        assert!(!managed_upgrade_is_supported(&UpgradePolicy::WebSocket));
        assert!(!managed_upgrade_is_supported(&UpgradePolicy::Opaque(
            UpgradeProtocol::new("test-echo").unwrap(),
        )));
    }
}
