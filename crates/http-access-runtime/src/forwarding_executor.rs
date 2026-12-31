//! Generation-owned standalone forwarding executor.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use access_identity::SensitiveBearer;
use bytes::{Buf, Bytes};
use credential_core::{CredentialError, TransportCredentialBatch};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, Version};
use http_access_types::{
    AllowedForwardingRoutes, BodyFraming, BodyRepresentation, ForwardingPlan,
    HTTP_IDENTITY_TOKEN_HEADER, HeaderField, HttpProtocol, HttpProtocolSet, HttpVersion, Route,
    SnapshotIdentity, TlsTrust, TransportSecurity, UpgradeIntent, UpgradePolicy, UpgradeProtocol,
    apply_header_mutation_batches,
};
use http_body::{Body, Frame, SizeHint};
use http_body_util::channel::Sender as BodyChannelSender;
use http_body_util::{Channel, Empty};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

mod parent_auth;
pub use parent_auth::{
    ParentAuthenticationFailure, ParentProxyAuthentication, ParentProxyBasicAuthentication,
    ParentProxyConnectMode, ParentProxyCredentialError,
};
use parent_auth::{ParentProxyAuthenticationHandle, classify_challenge};

use crate::endpoint_health::{ActiveProbePermit, EndpointHealthVerifier, RequestHealthPermit};
use crate::endpoint_probe::{
    MAX_ENDPOINT_PROBE_AUTHENTICATION_BYTES, MAX_ENDPOINT_PROBE_AUTHENTICATION_FIELDS,
    credential_destination_name,
};
use crate::forwarding_credentials::{publish_transport_batch, transport_projected_header_usage};
use crate::forwarding_request::{
    ForwardingRequestBody, ForwardingRequestExchange, RequestBodyErrorState,
};
use crate::forwarding_resources::{ForwardingResourceParts, SharedForwardingObservation};
use crate::forwarding_response::ForwardingResponseDriver;
use crate::forwarding_tls::ForwardingTlsError;
use crate::forwarding_tls::{ForwardingTlsActivator, ForwardingTlsRuntime};
use crate::h2_stream_cancellation::H2StreamExecutor;
use crate::{
    BodyStorageChargeError, Clock, EndpointProbeAuthentication, EndpointProbeAuthenticationError,
    EndpointProbeFailureCategory, EndpointProbeInput, EndpointProbeOutcome, ExecutionStage,
    ForwardingCancellation, ForwardingLocalResponse, ForwardingNetworkError,
    ForwardingNetworkGuard, ForwardingRequestHead, ForwardingResources, ForwardingResponseBody,
    ForwardingResponseHead, PreparedRequestHead, ResolvedForwardingTarget, RuntimeError,
    SanitizedRequestHead, SnapshotLease, SourceAttemptId, prepare_request_head,
    prepare_upgrade_request_head, sanitize_request_head, sanitize_response_headers,
    validate_header_projection,
};

trait ForwardingIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> ForwardingIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

type BoxForwardingIo = Box<dyn ForwardingIo>;

enum OriginRequestData {
    Direct(Bytes),
    Processed(ProcessedRequestEnvelope),
}

impl Buf for OriginRequestData {
    fn remaining(&self) -> usize {
        match self {
            Self::Direct(bytes) => bytes.remaining(),
            Self::Processed(envelope) => envelope.bytes.remaining(),
        }
    }

    fn chunk(&self) -> &[u8] {
        match self {
            Self::Direct(bytes) => bytes.chunk(),
            Self::Processed(envelope) => envelope.bytes.chunk(),
        }
    }

    fn advance(&mut self, count: usize) {
        match self {
            Self::Direct(bytes) => bytes.advance(count),
            Self::Processed(envelope) => envelope.bytes.advance(count),
        }
    }
}

struct ProcessedRequestEnvelope {
    bytes: Bytes,
    publication: Option<RequestSegmentLease>,
}

struct RequestSegmentState {
    publication: Mutex<Option<crate::StreamRequestEnvelopePublication>>,
    completion: Mutex<Option<oneshot::Sender<Result<(), RuntimeError>>>>,
    passive: Option<crate::StreamRequestPassivePublicationSignal>,
    finished: AtomicBool,
}

impl RequestSegmentState {
    fn new(
        publication: Option<crate::StreamRequestEnvelopePublication>,
        completion: oneshot::Sender<Result<(), RuntimeError>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            publication: Mutex::new(publication),
            completion: Mutex::new(Some(completion)),
            passive: None,
            finished: AtomicBool::new(false),
        })
    }

    fn passive(signal: crate::StreamRequestPassivePublicationSignal) -> Arc<Self> {
        Arc::new(Self {
            publication: Mutex::new(None),
            completion: Mutex::new(None),
            passive: Some(signal),
            finished: AtomicBool::new(false),
        })
    }

    fn accepted(&self) {
        if let Some(passive) = &self.passive {
            passive.publication_started();
        }
        if let Some(mut publication) = self
            .publication
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            publication.publication_started();
        }
    }

    fn finish(&self, delivered: bool) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        self.publication
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(passive) = &self.passive {
            passive.finish(delivered);
        }
        if let Some(completion) = self
            .completion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = completion.send(if delivered {
                Ok(())
            } else {
                Err(RuntimeError::ServiceFailure)
            });
        }
    }

    fn hyper_segment(self: &Arc<Self>) -> hyper::body::AccessRuntimeBodySegment {
        let accepted = Arc::clone(self);
        let completed = Arc::clone(self);
        hyper::body::AccessRuntimeBodySegment::new(
            Arc::new(move || accepted.accepted()),
            Arc::new(move |delivered| completed.finish(delivered)),
        )
    }
}

struct RequestSegmentLease {
    state: Arc<RequestSegmentState>,
    armed: bool,
}

impl RequestSegmentLease {
    fn new(state: Arc<RequestSegmentState>) -> Self {
        Self { state, armed: true }
    }

    fn into_hyper(mut self) -> hyper::body::AccessRuntimeBodySegment {
        let segment = self.state.hyper_segment();
        self.armed = false;
        segment
    }
}

impl Drop for RequestSegmentLease {
    fn drop(&mut self) {
        if self.armed {
            self.state.finish(false);
        }
    }
}

#[derive(Default)]
struct RequestBodyPublicationState {
    closed: bool,
    pending_data: VecDeque<RequestSegmentLease>,
    pending_terminal: VecDeque<RequestSegmentLease>,
}

#[derive(Clone, Default)]
struct RequestBodyPublication {
    state: Arc<Mutex<RequestBodyPublicationState>>,
}

impl RequestBodyPublication {
    fn register_data(&self, segment: RequestSegmentLease) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.closed {
            state.pending_data.push_back(segment);
        }
    }

    fn register_terminal(&self, segment: RequestSegmentLease) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.closed {
            state.pending_terminal.push_back(segment);
        }
    }

    fn close(&self) {
        let (pending_data, pending_terminal) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return;
            }
            state.closed = true;
            (
                std::mem::take(&mut state.pending_data),
                std::mem::take(&mut state.pending_terminal),
            )
        };
        drop((pending_data, pending_terminal));
    }

    fn hyper_extension(&self) -> hyper::body::AccessRuntimeBodyPublication {
        let data_state = Arc::clone(&self.state);
        let terminal_state = Arc::clone(&self.state);
        hyper::body::AccessRuntimeBodyPublication::new(
            Arc::new(move || {
                data_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pending_data
                    .pop_front()
                    .map(RequestSegmentLease::into_hyper)
            }),
            Arc::new(move || {
                terminal_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pending_terminal
                    .pop_front()
                    .map(RequestSegmentLease::into_hyper)
            }),
        )
    }
}

enum OriginRequestBody {
    Direct(RequestBodyErrorCapture<ForwardingRequestBody>),
    Observed {
        body: RequestBodyErrorCapture<ForwardingRequestBody>,
        tap: crate::StreamRequestPassiveTap,
        publication: RequestBodyPublication,
    },
    Processed {
        body: Channel<OriginRequestData, RuntimeError>,
        publication: RequestBodyPublication,
    },
}

impl Body for OriginRequestBody {
    type Data = OriginRequestData;
    type Error = RuntimeError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Direct(body) => Pin::new(body).poll_frame(context).map(|frame| {
                frame.map(|result| result.map(|frame| frame.map_data(OriginRequestData::Direct)))
            }),
            Self::Processed { body, publication } => match Pin::new(body).poll_frame(context) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(mut data) => {
                        let OriginRequestData::Processed(envelope) = &mut data else {
                            return Poll::Ready(Some(Err(RuntimeError::BindingMismatch)));
                        };
                        let Some(segment) = envelope.publication.take() else {
                            return Poll::Ready(Some(Err(RuntimeError::BindingMismatch)));
                        };
                        publication.register_data(segment);
                        Poll::Ready(Some(Ok(Frame::data(data))))
                    }
                    Err(frame) => Poll::Ready(Some(Ok(frame))),
                },
                other => other,
            },
            Self::Observed {
                body,
                tap,
                publication,
            } => match Pin::new(body).poll_frame(context) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => {
                        let (signal, observed) = crate::stream_request_passive_publication();
                        let state = RequestSegmentState::passive(signal);
                        tap.try_chunk(data.clone(), observed);
                        publication.register_data(RequestSegmentLease::new(state));
                        Poll::Ready(Some(Ok(Frame::data(OriginRequestData::Processed(
                            ProcessedRequestEnvelope {
                                bytes: data,
                                publication: None,
                            },
                        )))))
                    }
                    Err(frame) => {
                        let (signal, observed) = crate::stream_request_passive_publication();
                        let state = RequestSegmentState::passive(signal);
                        tap.source_complete(
                            crate::ForwardingSourceOutcome::Complete,
                            Some(observed),
                        );
                        publication.register_terminal(RequestSegmentLease::new(state));
                        Poll::Ready(Some(Ok(frame.map_data(OriginRequestData::Direct))))
                    }
                },
                Poll::Ready(Some(Err(error))) => {
                    tap.source_complete(passive_source_outcome(error), None);
                    Poll::Ready(Some(Err(error)))
                }
                Poll::Ready(None) => {
                    let (signal, observed) = crate::stream_request_passive_publication();
                    let state = RequestSegmentState::passive(signal);
                    tap.source_complete(crate::ForwardingSourceOutcome::Complete, Some(observed));
                    publication.register_terminal(RequestSegmentLease::new(state));
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Direct(body) | Self::Observed { body, .. } => body.is_end_stream(),
            Self::Processed { body, .. } => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Direct(body) | Self::Observed { body, .. } => body.size_hint(),
            Self::Processed { body, .. } => body.size_hint(),
        }
    }
}

const fn passive_source_outcome(error: RuntimeError) -> crate::ForwardingSourceOutcome {
    match error {
        RuntimeError::LimitExceeded | RuntimeError::BodyStorageCharge(_) => {
            crate::ForwardingSourceOutcome::Truncated
        }
        _ => crate::ForwardingSourceOutcome::TransportFailure,
    }
}

impl Drop for OriginRequestBody {
    fn drop(&mut self) {
        let publication = match self {
            Self::Observed { publication, .. } | Self::Processed { publication, .. } => publication,
            Self::Direct(_) => return,
        };
        // The transport body is the sole owner of queue viability. Once
        // it is dropped, no retained lease can ever reach Hyper/h2 even
        // though the relay sink still owns a publication handle.
        publication.close();
    }
}

struct ForwardingStreamRequestSource {
    body: ForwardingRequestBody,
    pending: Option<Bytes>,
    trailers: Arc<Mutex<Option<HeaderMap>>>,
    errors: RequestBodyErrorState,
    ended: bool,
}

impl crate::StreamRequestSource for ForwardingStreamRequestSource {
    fn next_chunk(
        &mut self,
        max_bytes: usize,
    ) -> crate::BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        Box::pin(async move {
            if self.ended {
                return Ok(None);
            }
            if let Some(mut pending) = self.pending.take() {
                let take = pending.len().min(max_bytes);
                let chunk = pending.split_to(take);
                if !pending.is_empty() {
                    self.pending = Some(pending);
                }
                let mut copied = Vec::new();
                if copied.try_reserve_exact(chunk.len()).is_err() {
                    let error =
                        RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable);
                    self.errors.record(error);
                    return Err(error);
                }
                copied.extend_from_slice(&chunk);
                return Ok(Some(copied));
            }
            loop {
                let frame =
                    std::future::poll_fn(|context| Pin::new(&mut self.body).poll_frame(context))
                        .await;
                let Some(frame) = frame else {
                    self.ended = true;
                    return Ok(None);
                };
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => {
                        self.errors.record(error);
                        return Err(error);
                    }
                };
                match frame.into_data() {
                    Ok(mut bytes) => {
                        let take = bytes.len().min(max_bytes);
                        let chunk = bytes.split_to(take);
                        if !bytes.is_empty() {
                            self.pending = Some(bytes);
                        }
                        let mut copied = Vec::new();
                        if copied.try_reserve_exact(chunk.len()).is_err() {
                            let error = RuntimeError::BodyStorageCharge(
                                BodyStorageChargeError::Unavailable,
                            );
                            self.errors.record(error);
                            return Err(error);
                        }
                        copied.extend_from_slice(&chunk);
                        return Ok(Some(copied));
                    }
                    Err(frame) => match frame.into_trailers() {
                        Ok(trailers) => {
                            let mut stored = self
                                .trailers
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if stored.replace(trailers).is_some() {
                                return Err(RuntimeError::InvalidInput);
                            }
                        }
                        Err(_) => return Err(RuntimeError::InvalidInput),
                    },
                }
            }
        })
    }
}

type HeldHeadPublisher = Box<
    dyn FnOnce(
            Option<crate::StreamHeadCredentials>,
            Option<crate::StreamRequestHeadPublication>,
        ) -> crate::BoxFuture<'static, Result<(), RuntimeError>>
        + Send,
>;

struct HyperStreamRequestSink {
    head: Option<HeldHeadPublisher>,
    body: Option<BodyChannelSender<OriginRequestData, RuntimeError>>,
    trailers: Arc<Mutex<Option<HeaderMap>>>,
    publication: RequestBodyPublication,
}

#[derive(Clone, Default)]
pub(crate) struct StreamRequestHealth(
    Arc<Mutex<Option<crate::endpoint_health::PassiveAttemptOutcome>>>,
);

impl StreamRequestHealth {
    fn record_relay_error(&self, kind: crate::StreamRequestRelayErrorKind) {
        use crate::endpoint_health::{
            PassiveAttemptOutcome, PassiveEndpointFailure, PassiveIgnoredOutcome,
        };
        let outcome = match kind {
            crate::StreamRequestRelayErrorKind::AtCapacity
            | crate::StreamRequestRelayErrorKind::RequestAtCapacity
            | crate::StreamRequestRelayErrorKind::StorageUnavailable
            | crate::StreamRequestRelayErrorKind::QuotaSubjectAtCapacity => {
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Capacity)
            }
            crate::StreamRequestRelayErrorKind::Cancelled => {
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Client)
            }
            crate::StreamRequestRelayErrorKind::SourceFailed
            | crate::StreamRequestRelayErrorKind::InvalidSourceChunk
            | crate::StreamRequestRelayErrorKind::EncodedMessageTooLarge
            | crate::StreamRequestRelayErrorKind::DecodedMessageTooLarge
            | crate::StreamRequestRelayErrorKind::InvalidEnvelopeFlags
            | crate::StreamRequestRelayErrorKind::IncompleteEnvelope
            | crate::StreamRequestRelayErrorKind::MessageCodingMismatch
            | crate::StreamRequestRelayErrorKind::MalformedCompressedMessage => {
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::RequestBody)
            }
            crate::StreamRequestRelayErrorKind::Denied
            | crate::StreamRequestRelayErrorKind::HeadCredentialFailed
            | crate::StreamRequestRelayErrorKind::InvalidDecision
            | crate::StreamRequestRelayErrorKind::DecisionDeadlineExceeded
            | crate::StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded
            | crate::StreamRequestRelayErrorKind::HookFailed
            | crate::StreamRequestRelayErrorKind::InternalFailure => {
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::LocalAdmission)
            }
            crate::StreamRequestRelayErrorKind::SinkFailed
            | crate::StreamRequestRelayErrorKind::PublicationContractViolation => {
                PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::HttpHandshake)
            }
        };
        self.record(outcome);
    }

    fn record(&self, outcome: crate::endpoint_health::PassiveAttemptOutcome) {
        let mut stored = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stored.get_or_insert(outcome);
    }

    fn get(&self) -> Option<crate::endpoint_health::PassiveAttemptOutcome> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl crate::StreamRequestSink for HyperStreamRequestSink {
    fn publish_head(
        &mut self,
        head_credentials: Option<crate::StreamHeadCredentials>,
        publication: Option<crate::StreamRequestHeadPublication>,
    ) -> crate::BoxFuture<'_, Result<(), RuntimeError>> {
        let Some(publish) = self.head.take() else {
            return Box::pin(async { Err(RuntimeError::BindingMismatch) });
        };
        publish(head_credentials, publication)
    }

    fn publish_envelope<'a>(
        &'a mut self,
        envelope: &'a [u8],
        publication: crate::StreamRequestEnvelopePublication,
    ) -> crate::BoxFuture<'a, Result<(), RuntimeError>> {
        Box::pin(async move {
            let Some(body) = self.body.as_mut() else {
                return Err(RuntimeError::ServiceFailure);
            };
            let (completion, delivered) = oneshot::channel();
            let state = RequestSegmentState::new(Some(publication), completion);
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(envelope.len()).map_err(|_| {
                RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable)
            })?;
            bytes.extend_from_slice(envelope);
            body.send_data(OriginRequestData::Processed(ProcessedRequestEnvelope {
                bytes: Bytes::from(bytes),
                publication: Some(RequestSegmentLease::new(state)),
            }))
            .await
            .map_err(|_| RuntimeError::ServiceFailure)?;
            delivered.await.map_err(|_| RuntimeError::ServiceFailure)?
        })
    }

    fn publish_half_close(&mut self) -> crate::BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async move {
            let Some(mut body) = self.body.take() else {
                return Err(RuntimeError::ServiceFailure);
            };
            let (completion, delivered) = oneshot::channel();
            let state = RequestSegmentState::new(None, completion);
            self.publication
                .register_terminal(RequestSegmentLease::new(state));
            let trailers = self
                .trailers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(trailers) = trailers {
                body.send_trailers(trailers)
                    .await
                    .map_err(|_| RuntimeError::ServiceFailure)?;
            }
            drop(body);
            delivered.await.map_err(|_| RuntimeError::ServiceFailure)?
        })
    }

    fn abort(&mut self, reason: crate::StreamRequestRelayErrorKind) {
        if let Some(body) = self.body.take() {
            body.abort(map_stream_request_runtime_error(reason));
        }
    }
}

enum OriginRequestSender<B> {
    Http1(http1::SendRequest<B>),
    Http2(http2::SendRequest<B>),
}

impl<B> OriginRequestSender<B>
where
    B: Body + Send + Unpin + 'static,
{
    async fn send_request(
        &mut self,
        request: Request<B>,
    ) -> Result<http::Response<Incoming>, hyper::Error> {
        match self {
            Self::Http1(sender) => sender.send_request(request).await,
            Self::Http2(sender) => sender.send_request(request).await,
        }
    }
}

#[derive(Clone, Copy)]
struct ResponseTrailerLimits {
    headers: usize,
    bytes: usize,
    h2_header_list_bytes: u32,
}

const EARLY_TERMINAL_FINISH_MILLIS: u64 = 5_000;
const ENDPOINT_PROBE_MAX_RESPONSE_HEADERS: usize = 256;
const ENDPOINT_PROBE_MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1_024;
const ENDPOINT_PROBE_MAX_RESPONSE_HEAD_BYTES_U32: u32 = 64 * 1_024;

pub(crate) enum ForwardingCredentialPublication {
    Standalone(Box<crate::ForwardingCredentials>),
    Managed(TransportCredentialBatch),
}

impl ForwardingCredentialPublication {
    fn matches_plan(&self, plan: &Arc<ForwardingPlan>) -> bool {
        match self {
            Self::Standalone(credentials) => credentials.matches_plan(plan),
            Self::Managed(_) => true,
        }
    }

    async fn publish(
        self,
        plan: &Arc<ForwardingPlan>,
        cancellation: &ForwardingCancellation,
        headers: &mut HeaderMap,
    ) -> Result<(), CredentialError> {
        match self {
            Self::Standalone(credentials) => credentials.publish(plan, cancellation, headers).await,
            Self::Managed(credentials) => {
                publish_transport_batch(plan, cancellation, headers, credentials)
            }
        }
    }

    fn projected_header_usage(
        &self,
        plan: &Arc<ForwardingPlan>,
        headers: &HeaderMap,
    ) -> Result<(usize, usize), ForwardingError> {
        match self {
            Self::Standalone(credentials) => credentials
                .projected_header_usage(plan, headers)
                .map_err(map_credential_error),
            Self::Managed(credentials) => {
                transport_projected_header_usage(plan, headers, credentials)
                    .map_err(map_credential_error)
            }
        }
    }
}

/// Sanitized generation-activation failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ForwardingActivationError {
    /// Activation was cancelled.
    #[error("forwarding activation was cancelled")]
    Cancelled,
    /// TLS trust or protocol activation failed.
    #[error("forwarding TLS activation failed")]
    Tls,
    /// Transport paths lack a health registry bound to this snapshot.
    #[error("forwarding health registry binding failed")]
    HealthBinding,
    /// Parent presentation was configured for a route that cannot consume it.
    #[error("forwarding parent presentation is invalid")]
    InvalidPresentation,
}

/// Move-only trusted bearer published only to an ACL Proxy parent hop.
pub struct AclProxyParentPresentation {
    handle: AclProxyParentPresentationHandle,
}

impl AclProxyParentPresentation {
    /// Wraps one validated bearer for dedicated parent-hop publication.
    #[must_use]
    pub fn new(bearer: SensitiveBearer) -> Self {
        Self {
            handle: AclProxyParentPresentationHandle {
                bearer: Arc::new(bearer),
            },
        }
    }

    /// Returns sensitive bytes retained by this presentation.
    #[must_use]
    pub fn retained_secret_bytes(&self) -> usize {
        self.handle.bearer.len()
    }

    #[cfg(test)]
    fn publish(&self, headers: &mut HeaderMap) -> Result<(), ForwardingError> {
        self.handle.publish(headers)
    }
}

#[derive(Clone)]
pub(crate) struct AclProxyParentPresentationHandle {
    bearer: Arc<SensitiveBearer>,
}

struct SensitiveHeaderValueOwner(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for SensitiveHeaderValueOwner {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AclProxyParentPresentationHandle {
    fn validate_projection(&self, headers: &HeaderMap) -> Result<(), ForwardingError> {
        let (field_count, name_value_bytes) = header_usage(headers)?;
        self.validate_projected_usage(headers, field_count, name_value_bytes)
    }

    fn validate_projected_usage(
        &self,
        headers: &HeaderMap,
        field_count: usize,
        name_value_bytes: usize,
    ) -> Result<(), ForwardingError> {
        let name = HeaderName::from_static(HTTP_IDENTITY_TOKEN_HEADER);
        if headers.contains_key(&name) {
            return Err(ForwardingError::Header);
        }
        let field_count = field_count.checked_add(1).ok_or(ForwardingError::Limit)?;
        let name_value_bytes = name_value_bytes
            .checked_add(name.as_str().len())
            .and_then(|total| total.checked_add(self.bearer.len()))
            .ok_or(ForwardingError::Limit)?;
        validate_header_projection(field_count, name_value_bytes)
            .map_err(|_| ForwardingError::Limit)?;
        Ok(())
    }

    fn publish(&self, headers: &mut HeaderMap) -> Result<(), ForwardingError> {
        self.validate_projection(headers)?;
        let name = HeaderName::from_static(HTTP_IDENTITY_TOKEN_HEADER);
        headers.try_reserve(1).map_err(|_| ForwardingError::Limit)?;
        let owner = self
            .bearer
            .expose(|bytes| SensitiveHeaderValueOwner(Zeroizing::new(bytes.to_vec())));
        let mut value = HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(owner))
            .map_err(|_| ForwardingError::Header)?;
        value.set_sensitive(true);
        if headers
            .try_insert(name, value)
            .map_err(|_| ForwardingError::Limit)?
            .is_some()
        {
            return Err(ForwardingError::Header);
        }
        Ok(())
    }
}

fn header_usage(headers: &HeaderMap) -> Result<(usize, usize), ForwardingError> {
    let bytes = headers
        .iter()
        .try_fold(0_usize, |total, (name, value)| {
            total
                .checked_add(name.as_str().len())?
                .checked_add(value.as_bytes().len())
        })
        .ok_or(ForwardingError::Limit)?;
    Ok((headers.len(), bytes))
}

/// Sanitized failures from the sole shared standalone executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ForwardingError {
    /// Exchange, target, executor, or resource bindings did not match.
    #[error("forwarding binding mismatch")]
    Binding,
    /// Header preparation or private conversion failed.
    #[error("forwarding request or response head failed")]
    Header,
    /// Network resolution evidence or connection establishment failed.
    #[error("forwarding network failed")]
    Network,
    /// TLS activation or handshake failed.
    #[error("forwarding TLS failed")]
    Tls,
    /// Private HTTP negotiation or transmission failed.
    #[error("forwarding HTTP failed")]
    Http,
    /// Credential resolution, rendering, or publication failed.
    #[error("forwarding credential publication failed")]
    Credential,
    /// The immediate parent rejected authentication or supplied an unusable challenge.
    #[error("parent proxy authentication failed")]
    ParentAuthentication(ParentAuthenticationFailure),
    /// A checked forwarding stage reached its deadline.
    #[error("forwarding stage timed out")]
    Timeout {
        /// Exact sanitized timeout cause.
        cause: crate::HttpTerminalCause,
        /// Nominal monotonic deadline when the timeout source exposes it.
        deadline_millis: Option<u64>,
    },
    /// A local request-target protection rule rejected forwarding.
    #[error("forwarding target was rejected")]
    RequestRejected,
    /// An active request processor denied the selected request.
    #[error("forwarding request was denied by policy")]
    PolicyDenied,
    /// Forwarding was cancelled by its owner.
    #[error("forwarding was cancelled")]
    Cancelled,
    /// Upgrade intent or negotiation was invalid.
    #[error("forwarding upgrade failed")]
    Upgrade,
    /// A checked resource limit was exceeded.
    #[error("forwarding resource limit exceeded")]
    Limit,
    /// The declared or observed request body exceeded its semantic byte limit.
    #[error("forwarding request body is too large")]
    RequestBodyTooLarge,
    /// Exact external body-storage accounting denied or could not commit a charge.
    #[error("forwarding body storage charge failed")]
    BodyStorageCharge(BodyStorageChargeError),
}

/// One ordinary sanitized upstream response.
pub struct ForwardingResponse {
    head: ForwardingResponseHead,
    source_attempt: SourceAttemptId,
    state: ForwardingResponseState,
    observation: Option<SharedForwardingObservation>,
}

pub(crate) enum ForwardingExecutionOutcome {
    Response(ForwardingResponse),
    Synthetic {
        response: crate::HttpUnitSyntheticResponse,
        terminal: crate::ForwardingTerminalOwner,
        observation: Option<SharedForwardingObservation>,
    },
}

impl ForwardingResponse {
    /// Borrows the sanitized response head.
    #[must_use]
    pub const fn head(&self) -> &ForwardingResponseHead {
        &self.head
    }

    /// Returns the selected upstream response-attempt identity.
    #[must_use]
    pub const fn source_attempt_id(&self) -> SourceAttemptId {
        self.source_attempt
    }

    /// Reports the response path chosen for this attempt to the exchange
    /// observer, releasing records held behind the selection.
    pub(crate) fn select(&self, selection: crate::ForwardingResponseSelection) {
        if let Some(observation) = self.observation.as_ref() {
            observation.response_selected(selection);
        }
    }

    pub(crate) fn observation(&self) -> Option<SharedForwardingObservation> {
        self.observation.clone()
    }

    pub(crate) fn with_observation(
        mut self,
        observation: Option<SharedForwardingObservation>,
    ) -> Self {
        self.observation = observation;
        self
    }

    /// Consumes an ordinary response into its neutral head and bounded body.
    ///
    /// # Errors
    ///
    /// Returns an upgrade error when the switching response is owned by the
    /// shared listener path.
    pub fn into_parts(
        self,
    ) -> Result<(ForwardingResponseHead, ForwardingResponseBody), ForwardingError> {
        match self.state {
            ForwardingResponseState::Ordinary(body) => {
                body.select_source_delivery_observation();
                Ok((self.head, body))
            }
            ForwardingResponseState::Upgrade(_) => Err(ForwardingError::Upgrade),
        }
    }

    /// Preserves delivery selection for the finite response gate, which may
    /// publish the upstream response or synthesize a locally sourced response.
    pub(crate) fn into_parts_for_finite_processing(
        self,
    ) -> Result<(ForwardingResponseHead, ForwardingResponseBody), ForwardingError> {
        match self.state {
            ForwardingResponseState::Ordinary(body) => Ok((self.head, body)),
            ForwardingResponseState::Upgrade(_) => Err(ForwardingError::Upgrade),
        }
    }

    pub(crate) fn into_state(self) -> (ForwardingResponseHead, ForwardingResponseState) {
        (self.head, self.state)
    }

    pub(crate) fn from_state(head: ForwardingResponseHead, state: ForwardingResponseState) -> Self {
        Self {
            head,
            source_attempt: SourceAttemptId::upstream(1)
                .expect("the first upstream attempt identifier is valid"),
            state,
            observation: None,
        }
    }
}

pub(crate) enum ForwardingResponseState {
    Ordinary(ForwardingResponseBody),
    Upgrade(Box<PrivateUpstreamUpgrade>),
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "upgrade state is consumed by the C05 shared listener"
    )
)]
pub(crate) struct PrivateUpstreamUpgrade {
    pub(crate) on_upgrade: hyper::upgrade::OnUpgrade,
    pub(crate) driver: ForwardingResponseDriver,
    pub(crate) admission: crate::ForwardingAdmission,
    pub(crate) retention: crate::ForwardingRetention,
    pub(crate) cancellation: ForwardingCancellation,
    pub(crate) terminal: crate::ForwardingTerminalOwner,
    pub(crate) body_errors: RequestBodyErrorState,
    pub(crate) observation: Option<SharedForwardingObservation>,
    pub(crate) handshake: crate::upgrade_runtime::UpgradeHandshake,
    pub(crate) downstream_extension_headers: Vec<HeaderField>,
    pub(crate) request_extension_headers: Vec<HeaderField>,
    pub(crate) response_extension_headers: Vec<HeaderField>,
    pub(crate) downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) absolute_deadline: u64,
}

/// Generation-owned sole executor for one bounded exact egress route set.
pub struct ForwardingExecutor {
    pub(crate) identity: Arc<()>,
    health_verifier: Option<EndpointHealthVerifier>,
    network: Arc<ForwardingNetworkGuard>,
    tls: ForwardingTlsActivator,
    protocols: HttpProtocolSet,
    origin_trust: TlsTrust,
    allowed_routes: AllowedForwardingRoutes,
    parent_authentication: Option<ParentProxyAuthentication>,
    snapshot_identity: SnapshotIdentity,
}

impl ForwardingExecutor {
    /// Activates exact network, protocol, route-set, trust, and snapshot ownership.
    ///
    /// # Errors
    ///
    /// Rejects cancellation, unavailable trust or protocol state, a foreign
    /// health registry or a transport path graph without its registry verifier.
    /// Any request or probe permit requires the issuing registry's verifier,
    /// including permits for fixed destinations.
    #[allow(clippy::too_many_arguments)]
    pub fn activate(
        network: Arc<ForwardingNetworkGuard>,
        protocols: HttpProtocolSet,
        origin_trust: TlsTrust,
        allowed_routes: AllowedForwardingRoutes,
        parent_authentication: Option<ParentProxyAuthentication>,
        health_verifier: Option<EndpointHealthVerifier>,
        snapshot: &SnapshotLease,
        cancellation: &ForwardingCancellation,
    ) -> Result<Self, ForwardingActivationError> {
        if cancellation.is_cancelled() {
            return Err(ForwardingActivationError::Cancelled);
        }
        if !snapshot.owns(allowed_routes.snapshot_identity()) {
            return Err(ForwardingActivationError::Tls);
        }
        if health_verifier.as_ref().map_or_else(
            || allowed_routes.has_transport_paths(),
            |verifier| !snapshot.owns(verifier.snapshot_identity()),
        ) {
            return Err(ForwardingActivationError::HealthBinding);
        }
        if parent_authentication
            .as_ref()
            .is_some_and(|auth| !auth.allows(allowed_routes.global_route()))
        {
            return Err(ForwardingActivationError::InvalidPresentation);
        }
        let tls = ForwardingTlsActivator::new(snapshot.clone());
        tls.activate_configuration(&protocols, &origin_trust, &allowed_routes, cancellation)
            .map_err(|error| match error {
                ForwardingTlsError::Cancelled => ForwardingActivationError::Cancelled,
                _ => ForwardingActivationError::Tls,
            })?;
        Ok(Self {
            identity: Arc::new(()),
            health_verifier,
            network,
            tls,
            protocols,
            origin_trust,
            allowed_routes,
            parent_authentication,
            snapshot_identity: snapshot.identity().clone(),
        })
    }

    /// Resolves a request using this executor's route graph, snapshot and health registry.
    /// A transport path requires the exact reservation used later for execution.
    ///
    /// # Errors
    ///
    /// Rejects foreign routes or permits before DNS. Resolution failures complete
    /// the permit with the corresponding classified outcome.
    pub async fn resolve_with_health_permit(
        &self,
        prepared: crate::PreparedForwardingTarget,
        cancellation: &ForwardingCancellation,
        health_permit: &mut Option<RequestHealthPermit>,
    ) -> Result<ResolvedForwardingTarget, ForwardingNetworkError> {
        self.network
            .resolve_checked(prepared, cancellation, health_permit, Some(self))
            .await
    }

    pub(crate) fn allows_resolution(
        &self,
        route: &Route,
        protocol: HttpProtocol,
        permit: Option<&RequestHealthPermit>,
    ) -> bool {
        self.protocols.protocols().contains(&protocol)
            && self.allowed_routes.contains(route)
            && crate::standalone_boundary::health_permit_matches_route(
                route,
                protocol,
                permit,
                self.health_verifier.as_ref(),
            )
    }

    pub(crate) fn allows_execution(
        &self,
        plan: &ForwardingPlan,
        target: &ResolvedForwardingTarget,
        permit: Option<&RequestHealthPermit>,
    ) -> bool {
        plan.snapshot_identity()
            .same_snapshot(&self.snapshot_identity)
            && self.allows_resolution(plan.route(), plan.origin_protocol(), permit)
            && target.matches_admission(&self.identity, permit)
    }

    /// Prepares explicit static authentication for one exact probe scope.
    ///
    /// Material is already loaded and rendered by activation. No credential
    /// source is read by this method or by probe execution.
    ///
    /// # Errors
    /// Rejects foreign snapshot references, unknown endpoints/protocols,
    /// insufficient transport protection, duplicate fields and storage overflow.
    pub fn prepare_endpoint_probe_authentication(
        &self,
        input: &EndpointProbeInput,
        credentials: Vec<credential_core::PreparedStaticCredential>,
    ) -> Result<EndpointProbeAuthentication, EndpointProbeAuthenticationError> {
        if !self.protocols.protocols().contains(&input.protocol())
            || !self.allowed_routes.contains_monitor_path(input.endpoint())
            || credentials
                .iter()
                .any(|credential| !credential.belongs_to(&self.snapshot_identity))
        {
            return Err(EndpointProbeAuthenticationError::Binding);
        }
        if credentials.is_empty() || credentials.len() > MAX_ENDPOINT_PROBE_AUTHENTICATION_FIELDS {
            return Err(EndpointProbeAuthenticationError::InvalidActions);
        }
        let security = self.endpoint_probe_security(input);
        let mut bytes = 0_usize;
        for (index, credential) in credentials.iter().enumerate() {
            if !credential.transport_requirement().allows(&security) {
                return Err(EndpointProbeAuthenticationError::Transport);
            }
            let name = credential_destination_name(credential);
            HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| EndpointProbeAuthenticationError::InvalidActions)?;
            if credentials[..index]
                .iter()
                .any(|previous| credential_destination_name(previous) == name)
            {
                return Err(EndpointProbeAuthenticationError::InvalidActions);
            }
            bytes = bytes
                .checked_add(name.len())
                .and_then(|bytes| bytes.checked_add(credential.retained_secret_bytes()))
                .filter(|bytes| *bytes <= MAX_ENDPOINT_PROBE_AUTHENTICATION_BYTES)
                .ok_or(EndpointProbeAuthenticationError::InvalidActions)?;
        }
        // Include the fixed authority field in the ordinary transport ceiling.
        let authority_bytes = input
            .endpoint()
            .upstream_authority()
            .ok_or(EndpointProbeAuthenticationError::Binding)?
            .host()
            .as_str()
            .len()
            + 4;
        validate_header_projection(credentials.len() + 1, bytes + authority_bytes)
            .map_err(|_| EndpointProbeAuthenticationError::InvalidActions)?;
        Ok(EndpointProbeAuthentication {
            snapshot: self.snapshot_identity.clone(),
            executor_identity: Arc::clone(&self.identity),
            input: input.clone(),
            credentials: credentials.into_boxed_slice(),
        })
    }

    fn endpoint_probe_security(&self, input: &EndpointProbeInput) -> TransportSecurity {
        match input.endpoint().transport() {
            http_access_types::DirectEndpointTransport::Http => TransportSecurity::Cleartext,
            http_access_types::DirectEndpointTransport::Https => {
                TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                    input
                        .endpoint()
                        .upstream_authority()
                        .expect("checked probe has authority")
                        .host()
                        .clone(),
                    self.origin_trust.clone(),
                ))
            }
        }
    }

    /// Executes one fresh, explicitly authenticated or credential-free active probe against an exact
    /// named endpoint and protocol owned by this activated generation.
    ///
    /// The total monotonic deadline covers resolution, connect, optional TLS,
    /// the selected HTTP handshake, request publication, and one bounded
    /// response head. Redirects are returned as statuses and never followed.
    /// A transport path requires its single-use active permit from this generation.
    pub async fn probe_endpoint(
        &self,
        input: &EndpointProbeInput,
        authentication: Option<&EndpointProbeAuthentication>,
        permit: Option<&ActiveProbePermit>,
        cancellation: &ForwardingCancellation,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> EndpointProbeOutcome {
        if cancellation.is_cancelled() {
            return EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Cancelled);
        }
        if clock.monotonic_millis() >= absolute_deadline_millis {
            return EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Timeout);
        }
        if !self.protocols.protocols().contains(&input.protocol())
            || !self.allowed_routes.contains_monitor_path(input.endpoint())
        {
            return EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Binding);
        }
        if authentication.is_some_and(|authentication| {
            !authentication.belongs_to(&self.snapshot_identity, &self.identity, input)
                || authentication.credentials.iter().any(|credential| {
                    !credential
                        .transport_requirement()
                        .allows(&self.endpoint_probe_security(input))
                })
        }) {
            return EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Binding);
        }
        let admitted = match permit {
            Some(permit) => self.health_verifier.as_ref().is_some_and(|verifier| {
                verifier.matches_probe(permit, input.endpoint(), input.protocol())
                    && permit.claim_execution()
            }),
            None => input.endpoint().transport_pool_id().is_none(),
        };
        if !admitted {
            return EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Binding);
        }
        let resolved = match self
            .network
            .resolve_endpoint_probe(
                input,
                cancellation,
                clock.as_ref(),
                absolute_deadline_millis,
            )
            .await
        {
            Ok(resolved) => resolved,
            Err(error) => return EndpointProbeOutcome::Failed(map_probe_network_error(error)),
        };
        let stream = match with_probe_network_deadline(
            cancellation,
            Arc::clone(&clock),
            absolute_deadline_millis,
            self.network.connect_endpoint_probe(resolved),
        )
        .await
        {
            Ok(stream) => stream,
            Err(category) => return EndpointProbeOutcome::Failed(category),
        };
        let mut stream: BoxForwardingIo = Box::new(stream);
        if input.endpoint().transport() == http_access_types::DirectEndpointTransport::Https {
            stream = match with_probe_tls_deadline(
                cancellation,
                Arc::clone(&clock),
                absolute_deadline_millis,
                self.tls.connect_endpoint_probe(
                    stream,
                    input.endpoint(),
                    input.protocol(),
                    cancellation,
                ),
            )
            .await
            {
                Ok(stream) => Box::new(stream),
                Err(category) => return EndpointProbeOutcome::Failed(category),
            };
        }
        let status = match probe_response_head(
            stream,
            input,
            authentication,
            cancellation,
            clock,
            absolute_deadline_millis,
        )
        .await
        {
            Ok(status) => status,
            Err(category) => return EndpointProbeOutcome::Failed(category),
        };
        if input.success_statuses().contains(&status) {
            EndpointProbeOutcome::Healthy { status }
        } else {
            EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Status)
        }
    }

    /// Consumes one exact exchange, resolved target, and lifetime bundle.
    ///
    /// # Errors
    ///
    /// Returns only sanitized binding, deadline, network, TLS, HTTP, credential,
    /// upgrade, request-body size, and resource failures. No origin byte is
    /// written before all executor, target, admission, and request-head checks
    /// succeed.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn execute(
        &self,
        exchange: crate::StandaloneExchange,
        target: ResolvedForwardingTarget,
        resources: ForwardingResources,
    ) -> Result<ForwardingResponse, ForwardingError> {
        match Box::pin(self.execute_with_options(exchange, target, resources, None, None)).await? {
            ForwardingExecutionOutcome::Response(response) => Ok(response),
            ForwardingExecutionOutcome::Synthetic { .. } => {
                unreachable!("no request-stream processing was attached")
            }
        }
    }

    /// Executes one selected endpoint attempt with its exact reservation.
    /// Passive evidence ends at the first valid response head or terminal
    /// pre-head outcome. Active-only paths also require this permit.
    ///
    /// # Errors
    ///
    /// Returns the same sanitized errors as [`Self::execute`], including an
    /// existing binding error when the permit names another endpoint/protocol.
    pub async fn execute_with_health_permit(
        &self,
        exchange: crate::StandaloneExchange,
        target: ResolvedForwardingTarget,
        resources: ForwardingResources,
        health_permit: crate::endpoint_health::RequestHealthPermit,
    ) -> Result<ForwardingResponse, ForwardingError> {
        match Box::pin(self.execute_with_options(
            exchange,
            target,
            resources,
            Some(health_permit),
            None,
        ))
        .await?
        {
            ForwardingExecutionOutcome::Response(response) => Ok(response),
            ForwardingExecutionOutcome::Synthetic { .. } => {
                unreachable!("no request-stream processing was attached")
            }
        }
    }

    pub(crate) async fn execute_with_request_stream_processing(
        &self,
        exchange: crate::StandaloneExchange,
        target: ResolvedForwardingTarget,
        resources: ForwardingResources,
        health_permit: Option<crate::endpoint_health::RequestHealthPermit>,
        processing: crate::StreamRequestProcessing,
    ) -> Result<ForwardingExecutionOutcome, ForwardingError> {
        Box::pin(self.execute_with_options(
            exchange,
            target,
            resources,
            health_permit,
            Some(crate::StreamRequestAttachment::Active(processing)),
        ))
        .await
    }

    pub(crate) async fn execute_with_request_stream_observation(
        &self,
        exchange: crate::StandaloneExchange,
        target: ResolvedForwardingTarget,
        resources: ForwardingResources,
        health_permit: Option<crate::endpoint_health::RequestHealthPermit>,
        observation: crate::StreamRequestObservationProcessing,
    ) -> Result<ForwardingExecutionOutcome, ForwardingError> {
        Box::pin(self.execute_with_options(
            exchange,
            target,
            resources,
            health_permit,
            Some(crate::StreamRequestAttachment::Observe(observation)),
        ))
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_with_options(
        &self,
        exchange: crate::StandaloneExchange,
        target: ResolvedForwardingTarget,
        resources: ForwardingResources,
        health_permit: Option<crate::endpoint_health::RequestHealthPermit>,
        request_stream_processing: Option<crate::StreamRequestAttachment>,
    ) -> Result<ForwardingExecutionOutcome, ForwardingError> {
        let plan = exchange.plan_arc();
        let clock = exchange.clock();
        let absolute_deadline = exchange.absolute_deadline_millis();
        let parts = resources.into_parts();
        let ForwardingResourceParts {
            observation,
            admission,
            retention,
            cancellation,
            terminal,
            downstream_abort,
            loop_marker,
            credentials,
            upgrade_handshake,
            request_publication_owner,
        } = parts;
        let credentials = credentials
            .map(Box::new)
            .map(ForwardingCredentialPublication::Standalone);
        let mut admission = Some(admission);
        let mut retention = Some(retention);
        let mut terminal = Some(terminal);
        let mut health_permit = health_permit;
        let mut health_outcome = None;
        let request_stream_health = request_stream_processing.as_ref().and_then(|processing| {
            matches!(processing, crate::StreamRequestAttachment::Active(_))
                .then(StreamRequestHealth::default)
        });
        let early_failure_observation = observation.clone();
        let execution = async {
            if !self.allows_execution(&plan, &target, health_permit.as_ref()) {
                return Err(ForwardingError::Binding);
            }
            ForwardingResourceParts::validate_bindings(
                admission.as_ref().ok_or(ForwardingError::Binding)?,
                retention.as_ref().ok_or(ForwardingError::Binding)?,
                &plan,
            )
            .map_err(map_runtime_error)?;
            if plan
                .route()
                .direct_target()
                .and_then(http_access_types::DirectConnectTarget::named_endpoint)
                .is_some_and(|endpoint| {
                    !endpoint
                        .transport()
                        .matches_security(plan.origin_security())
                })
                || matches!(
                    plan.origin_security(),
                    TransportSecurity::Tls(intent) if intent.trust() != &self.origin_trust
                )
            {
                return Err(ForwardingError::Binding);
            }
            target
                .validate_for(&self.network, &exchange, &cancellation)
                .map_err(map_network_error)?;
            if cancellation.is_cancelled() {
                return Err(ForwardingError::Cancelled);
            }
            let stream_request_selected = matches!(
                request_stream_processing.as_ref(),
                Some(crate::StreamRequestAttachment::Active(_))
            );
            if (credentials.is_some() && plan.credential_mutations().is_empty())
                || (credentials.is_none()
                    && !plan.credential_mutations().is_empty()
                    && !stream_request_selected)
                || credentials
                    .as_ref()
                    .is_some_and(|credentials| !credentials.matches_plan(&plan))
            {
                return Err(ForwardingError::Binding);
            }
            let tls = self
                .tls
                .activate_plan(&plan, &cancellation)
                .map_err(map_tls_error)?;
            if !tls.matches_plan(&plan) {
                return Err(ForwardingError::Binding);
            }
            let prepared = prepare_forwarding_request(
                exchange,
                &plan,
                observation.as_ref(),
                admission.as_ref().ok_or(ForwardingError::Binding)?,
                retention.as_ref().ok_or(ForwardingError::Binding)?,
                ForwardingRequestPreparationResources {
                    loop_marker,
                    upgrade_handshake: upgrade_handshake.as_ref(),
                    publication_owner: request_publication_owner,
                },
            )?;
            let connected_presentation = if matches!(
                plan.route(),
                Route::AclProxyParent { .. } | Route::GenericParent { .. }
            ) && plan.route() == self.allowed_routes.global_route()
            {
                if let Some(presentation) = &self.parent_authentication {
                    match plan.origin_security() {
                        TransportSecurity::Cleartext => {
                            if !(stream_request_selected
                                && credentials.is_none()
                                && !plan.credential_mutations().is_empty())
                            {
                                let (field_count, name_value_bytes) =
                                    credentials.as_ref().map_or_else(
                                        || header_usage(prepared.request.headers()),
                                        |credentials| {
                                            credentials.projected_header_usage(
                                                &plan,
                                                prepared.request.headers(),
                                            )
                                        },
                                    )?;
                                presentation.handle().validate_projected_usage(
                                    prepared.request.headers(),
                                    field_count,
                                    name_value_bytes,
                                )?;
                            }
                            // A held-head stream output has no exact header projection until
                            // message zero returns. Publication below applies the credentials
                            // first, then validates the parent presentation against the exact
                            // resulting head.
                            Some(presentation.handle())
                        }
                        TransportSecurity::Tls(_) => {
                            let request = parent_connect_request(plan.origin())?;
                            presentation
                                .handle()
                                .validate_projection(request.headers())?;
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let connect_deadline = crate::capped_stage_deadline(
                clock.as_ref(),
                absolute_deadline,
                plan.timeouts(),
                ExecutionStage::Connect,
            )
            .map_err(map_runtime_error)?;
            let stream = match self
                .connect_transport(
                    target,
                    &plan,
                    &tls,
                    &cancellation,
                    Arc::clone(&clock),
                    connect_deadline,
                    absolute_deadline,
                    &mut health_outcome,
                )
                .await
            {
                Ok(stream) => stream,
                Err(error) => {
                    if health_outcome.is_none() {
                        health_outcome = passive_connect_outcome(error);
                    }
                    return Err(error);
                }
            };
            let response_head_status = Arc::new(AtomicU16::new(0));
            let result = execute_connected(ConnectedForwardingExecution::new(
                stream,
                prepared,
                Arc::clone(&plan),
                observation,
                admission.take().ok_or(ForwardingError::Binding)?,
                retention.take().ok_or(ForwardingError::Binding)?,
                cancellation.clone(),
                terminal.take().ok_or(ForwardingError::Binding)?,
                credentials,
                upgrade_handshake,
                downstream_abort,
                connected_presentation,
                Arc::clone(&clock),
                absolute_deadline,
                connect_deadline,
                Arc::clone(&response_head_status),
                request_stream_processing,
                request_stream_health.clone(),
            ))
            .await;
            let observed_status = response_head_status.load(Ordering::Acquire);
            match (&result, observed_status) {
                (_, status) if status != 0 => {
                    health_outcome = Some(passive_response_head_outcome(status));
                }
                (Ok(ForwardingExecutionOutcome::Response(response)), 0) => {
                    health_outcome = Some(passive_response_head_outcome(response.head().status()));
                }
                (Ok(ForwardingExecutionOutcome::Synthetic { .. }), 0) => {
                    health_outcome = Some(passive_pre_head_outcome(ForwardingError::Binding));
                }
                (Err(error), 0) => {
                    health_outcome = request_stream_health
                        .as_ref()
                        .and_then(StreamRequestHealth::get)
                        .or_else(|| Some(passive_pre_head_outcome(*error)));
                }
                _ => unreachable!("response status match is exhaustive"),
            }
            result
        }
        .await;
        if let Some(permit) = health_permit.take() {
            let outcome = health_outcome.unwrap_or_else(|| match &execution {
                Ok(ForwardingExecutionOutcome::Response(response)) => {
                    passive_response_head_outcome(response.head().status())
                }
                Ok(ForwardingExecutionOutcome::Synthetic { .. }) => {
                    passive_pre_head_outcome(ForwardingError::Binding)
                }
                Err(error) => passive_pre_head_outcome(*error),
            });
            let _ = permit.complete(outcome);
        }
        match execution {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                finish_early_terminal(
                    &mut terminal,
                    early_failure_observation.as_ref(),
                    error,
                    Arc::clone(&clock),
                )
                .await;
                Err(error)
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn connect_transport(
        &self,
        target: ResolvedForwardingTarget,
        plan: &ForwardingPlan,
        tls: &ForwardingTlsRuntime,
        cancellation: &ForwardingCancellation,
        clock: Arc<dyn Clock>,
        connect_deadline: u64,
        absolute_deadline: u64,
        health_outcome: &mut Option<crate::endpoint_health::PassiveAttemptOutcome>,
    ) -> Result<BoxForwardingIo, ForwardingError> {
        let timeout_cause = connect_timeout_cause(connect_deadline, absolute_deadline);
        let authentication = (plan.route() == self.allowed_routes.global_route())
            .then_some(self.parent_authentication.as_ref())
            .flatten();
        let mut retry_target = if matches!(plan.origin_security(), TransportSecurity::Tls(_))
            && authentication.is_some_and(ParentProxyAuthentication::challenge_connect)
        {
            Some(
                target
                    .parent_authentication_retry()
                    .map_err(map_network_error)?,
            )
        } else {
            None
        };
        let connected = with_deadline(
            cancellation,
            Arc::clone(&clock),
            connect_deadline,
            timeout_cause,
            async {
                self.network.connect(target).await.map_err(|error| {
                    *health_outcome = Some(crate::classify_endpoint_resolution_error(error));
                    map_network_error(error)
                })
            },
        )
        .await?;
        let mut stream: BoxForwardingIo = Box::new(connected.stream);
        match plan.route() {
            Route::Direct { .. } => {
                if matches!(plan.origin_security(), TransportSecurity::Tls(_)) {
                    let connected_tls = with_deadline(
                        cancellation,
                        Arc::clone(&clock),
                        connect_deadline,
                        timeout_cause,
                        async {
                            tls.connect_origin(stream, cancellation)
                                .await
                                .map_err(|error| {
                                    *health_outcome = Some(passive_tls_outcome(error));
                                    map_tls_error(error)
                                })
                        },
                    )
                    .await;
                    stream = match connected_tls {
                        Ok(stream) => Box::new(stream),
                        Err(error) => {
                            if health_outcome.is_none() {
                                *health_outcome = Some(match error {
                                    ForwardingError::Timeout { .. } => {
                                        crate::endpoint_health::PassiveAttemptOutcome::EndpointFailure(
                                            crate::endpoint_health::PassiveEndpointFailure::Tls,
                                        )
                                    }
                                    _ => passive_pre_head_outcome(error),
                                });
                            }
                            return Err(error);
                        }
                    };
                }
            }
            Route::GenericParent { security, .. } | Route::AclProxyParent { security, .. } => {
                let tunnel_origin = matches!(plan.origin_security(), TransportSecurity::Tls(_));
                let parent_protocol =
                    if tunnel_origin || !matches!(plan.upgrade(), UpgradePolicy::Deny) {
                        HttpProtocol::Http1
                    } else {
                        plan.origin_protocol()
                    };
                let presentation = authentication.map(ParentProxyAuthentication::handle);
                let basic_configured = presentation
                    .as_ref()
                    .is_some_and(ParentProxyAuthenticationHandle::is_basic);
                loop {
                    if matches!(security, TransportSecurity::Tls(_)) {
                        stream = Box::new(
                            with_deadline(
                                cancellation,
                                Arc::clone(&clock),
                                connect_deadline,
                                timeout_cause,
                                async {
                                    tls.connect_parent(stream, parent_protocol, cancellation)
                                        .await
                                        .map_err(map_tls_error)
                                },
                            )
                            .await?,
                        );
                    }
                    if !tunnel_origin {
                        break;
                    }
                    let result = establish_parent_tunnel(
                        stream,
                        plan.origin(),
                        if retry_target.is_some() {
                            None
                        } else {
                            presentation.as_ref()
                        },
                        basic_configured,
                        cancellation,
                        Arc::clone(&clock),
                        connect_deadline,
                        timeout_cause,
                    )
                    .await;
                    match result {
                        Ok(tunnel) => {
                            stream = Box::new(tunnel);
                            break;
                        }
                        Err(ForwardingError::ParentAuthentication(
                            ParentAuthenticationFailure::CredentialsRejected,
                        )) if retry_target.is_some() => {
                            // The first request had no credentials. Reuse only the pinned
                            // destination capability; connect rechecks local protection and
                            // peer identity before and after the new socket is established.
                            let retry = retry_target.take().ok_or(ForwardingError::Binding)?;
                            let connected = with_deadline(
                                cancellation,
                                Arc::clone(&clock),
                                connect_deadline,
                                timeout_cause,
                                async {
                                    self.network.connect(retry).await.map_err(map_network_error)
                                },
                            )
                            .await?;
                            stream = Box::new(connected.stream);
                        }
                        Err(error) => return Err(error),
                    }
                }
                if tunnel_origin {
                    let TransportSecurity::Tls(_) = plan.origin_security() else {
                        unreachable!("tunnel_origin is derived from TLS intent");
                    };
                    stream = Box::new(
                        with_deadline(
                            cancellation,
                            clock,
                            connect_deadline,
                            timeout_cause,
                            async {
                                tls.connect_origin(stream, cancellation)
                                    .await
                                    .map_err(map_tls_error)
                            },
                        )
                        .await?,
                    );
                }
            }
        }
        Ok(stream)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn send_ordinary(
        stream: BoxForwardingIo,
        request: Request<ForwardingRequestBody>,
        plan: Arc<ForwardingPlan>,
        observation: Option<SharedForwardingObservation>,
        admission: &mut Option<crate::ForwardingAdmission>,
        retention: &mut Option<crate::ForwardingRetention>,
        cancellation: ForwardingCancellation,
        terminal: &mut Option<crate::ForwardingTerminalOwner>,
        credentials: Option<ForwardingCredentialPublication>,
        downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
        parent_authentication: Option<ParentProxyAuthenticationHandle>,
        clock: Arc<dyn Clock>,
        absolute_deadline: u64,
        connect_deadline: u64,
        response_head_status: Arc<AtomicU16>,
        request_stream_processing: Option<crate::StreamRequestAttachment>,
        request_stream_health: Option<StreamRequestHealth>,
    ) -> Result<ForwardingExecutionOutcome, ForwardingError> {
        let response_header_policy = request.body().ingress_header_policy();
        let body_errors = RequestBodyErrorState::default();
        let (parts, body) = request.into_parts();
        let publication_fence = body.publication_fence();
        let mut stream_source = None;
        let mut stream_relay = None;
        let mut selected_processing = None;
        let mut stream_body_sender = None;
        let mut stream_body_publication = None;
        let origin_body = match request_stream_processing {
            Some(crate::StreamRequestAttachment::Active(processing)) => {
                if plan.origin_protocol() != HttpProtocol::Http2 {
                    return Err(ForwardingError::Binding);
                }
                let effective_headers = neutral_headers(&parts.headers)?;
                processing
                    .validate_headers(&effective_headers)
                    .map_err(|_| ForwardingError::Binding)?;
                let trailers = Arc::new(Mutex::new(None));
                stream_source = Some(ForwardingStreamRequestSource {
                    body,
                    pending: None,
                    trailers: Arc::clone(&trailers),
                    errors: body_errors.clone(),
                    ended: false,
                });
                selected_processing = Some((processing, trailers));
                let (sender, channel) = Channel::new(1);
                stream_body_sender = Some(sender);
                let publication = RequestBodyPublication::default();
                stream_body_publication = Some(publication.clone());
                OriginRequestBody::Processed {
                    body: channel,
                    publication,
                }
            }
            Some(crate::StreamRequestAttachment::Observe(observation)) => {
                if plan.origin_protocol() != HttpProtocol::Http2 {
                    return Err(ForwardingError::Binding);
                }
                let effective_headers = neutral_headers(&parts.headers)?;
                let tap = observation.attach(&effective_headers, cancellation.clone());
                let publication = RequestBodyPublication::default();
                stream_body_publication = Some(publication.clone());
                OriginRequestBody::Observed {
                    body: RequestBodyErrorCapture::new(body, body_errors.clone()),
                    tap,
                    publication,
                }
            }
            None => {
                OriginRequestBody::Direct(RequestBodyErrorCapture::new(body, body_errors.clone()))
            }
        };
        let mut request = Request::from_parts(parts, origin_body);
        if let Some(publication) = stream_body_publication.as_ref() {
            request
                .extensions_mut()
                .insert(publication.hyper_extension());
        }
        let limits = response_trailer_limits(plan.as_ref())?;
        let protocol = plan.origin_protocol();
        let (mut sender, driver) = with_deadline(
            &cancellation,
            Arc::clone(&clock),
            connect_deadline,
            connect_timeout_cause(connect_deadline, absolute_deadline),
            async move { establish_origin_connection(stream, protocol, limits).await },
        )
        .await?;
        let stream_selected = selected_processing.is_some();
        let mut credentials = credentials;
        let basic_configured = parent_authentication
            .as_ref()
            .is_some_and(ParentProxyAuthenticationHandle::is_basic);
        let mut parent_authentication = parent_authentication;
        if !stream_selected {
            if let Some(credentials) = credentials.take() {
                let publication = with_deadline(
                    &cancellation,
                    Arc::clone(&clock),
                    absolute_deadline,
                    crate::HttpTerminalCause::RequestTimeout,
                    async {
                        credentials
                            .publish(&plan, &cancellation, request.headers_mut())
                            .await
                            .map_err(map_credential_error)
                    },
                )
                .await;
                if let Err(error) = publication {
                    let _ = driver
                        .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                        .await;
                    return Err(error);
                }
            }
            if let Some(presentation) = parent_authentication.take()
                && let Err(error) = presentation.publish(request.headers_mut())
            {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        }
        if let Some((processing, trailers)) = selected_processing {
            // A transformed message stream has no stable aggregate length.
            // HTTP/2 DATA and END_STREAM are the sole canonical framing.
            request.headers_mut().remove(http::header::CONTENT_LENGTH);
            let effective_headers = neutral_headers(request.headers()).inspect_err(|_| {
                if let Some(health) = request_stream_health.as_ref() {
                    health.record(crate::endpoint_health::PassiveAttemptOutcome::Ignored(
                        crate::endpoint_health::PassiveIgnoredOutcome::LocalAdmission,
                    ));
                }
            })?;
            processing
                .validate_headers(&effective_headers)
                .map_err(|_| {
                    if let Some(health) = request_stream_health.as_ref() {
                        health.record(crate::endpoint_health::PassiveAttemptOutcome::Ignored(
                            crate::endpoint_health::PassiveIgnoredOutcome::LocalAdmission,
                        ));
                    }
                    ForwardingError::Binding
                })?;
            let (relay, observation) = processing.into_parts(cancellation.clone());
            stream_relay = Some((relay, observation, trailers));
        }
        if cancellation.is_cancelled() {
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(ForwardingError::Cancelled);
        }
        let response = async {
            let response = if let Some((relay, mut relay_observation, trailers)) = stream_relay {
                let Some(mut source) = stream_source else {
                    return Err(ForwardingError::Binding);
                };
                let Some(body_sender) = stream_body_sender else {
                    return Err(ForwardingError::Binding);
                };
                let (upstream_response, mut upstream_response_rx) = oneshot::channel();
                let (head_published, mut head_published_rx) = oneshot::channel();
                let request_cancellation = cancellation.clone();
                let request_errors = body_errors.clone();
                let base_credentials = credentials.take();
                let presentation = parent_authentication.take();
                let head_plan = Arc::clone(&plan);
                let head_clock = Arc::clone(&clock);
                let publish_head: HeldHeadPublisher = Box::new(move |head_credentials, publication| {
                    Box::pin(async move {
                        let (head_plan, head_credentials) = match head_credentials {
                            Some(head) => head.into_bound_parts(&head_plan)?,
                            None => (head_plan, None),
                        };
                        let head_credentials = head_credentials
                            .map(Box::new)
                            .map(ForwardingCredentialPublication::Standalone);
                        let credentials = match (base_credentials, head_credentials) {
                            (Some(_), Some(_)) => return Err(RuntimeError::BindingMismatch),
                            (base, supplied) => base.or(supplied),
                        };
                        if credentials.is_some() == head_plan.credential_mutations().is_empty()
                            || credentials
                                .as_ref()
                                .is_some_and(|credentials| !credentials.matches_plan(&head_plan))
                        {
                            return Err(RuntimeError::BindingMismatch);
                        }
                        if let Some(credentials) = credentials {
                            with_deadline(
                                &request_cancellation,
                                Arc::clone(&head_clock),
                                absolute_deadline,
                                crate::HttpTerminalCause::RequestTimeout,
                                async {
                                    credentials
                                        .publish(
                                            &head_plan,
                                            &request_cancellation,
                                            request.headers_mut(),
                                        )
                                        .await
                                        .map_err(map_credential_error)
                                },
                            )
                            .await
                            .map_err(|error| match error {
                                ForwardingError::Cancelled => RuntimeError::Cancelled,
                                ForwardingError::Timeout { .. } => RuntimeError::DeadlineExceeded,
                                ForwardingError::Credential => {
                                    RuntimeError::CredentialPublicationFailed
                                }
                                ForwardingError::Binding => RuntimeError::BindingMismatch,
                                ForwardingError::Limit => RuntimeError::LimitExceeded,
                                _ => RuntimeError::ServiceFailure,
                            })?;
                        }
                        if let Some(presentation) = presentation {
                            presentation
                                .publish(request.headers_mut())
                                .map_err(|error| match error {
                                    ForwardingError::Limit => RuntimeError::LimitExceeded,
                                    _ => RuntimeError::BindingMismatch,
                                })?;
                        }
                        let (started, started_rx) = oneshot::channel();
                        drop(tokio::spawn(async move {
                            let mut send = Box::pin(sender.send_request(request));
                            let mut started = Some(started);
                            let mut head_published = Some(head_published);
                            let mut publication = publication;
                            let result = std::future::poll_fn(|context| {
                                let polled = send.as_mut().poll(context);
                                if let Some(fence) = publication_fence.as_ref() {
                                    fence.cross();
                                }
                                if let Some(publication) = publication.as_mut() {
                                    publication.publication_started();
                                }
                                if let Some(started) = started.take() {
                                    let _ = started.send(());
                                    if let Some(head_published) = head_published.take() {
                                        let _ = head_published.send(());
                                    }
                                }
                                polled
                            })
                            .await;
                            if result.is_err() {
                                request_errors.record(map_stream_request_runtime_error(
                                    crate::StreamRequestRelayErrorKind::SinkFailed,
                                ));
                            }
                            let _ = upstream_response.send(result);
                        }));
                        started_rx.await.map_err(|_| {
                            if request_cancellation.is_cancelled() {
                                RuntimeError::ServiceFailure
                            } else {
                                RuntimeError::BindingMismatch
                            }
                        })
                    })
                });
                let mut sink = HyperStreamRequestSink {
                    head: Some(publish_head),
                    body: Some(body_sender),
                    trailers,
                    publication: stream_body_publication.ok_or(ForwardingError::Binding)?,
                };
                let relay_errors = body_errors.clone();
                let relay_health = request_stream_health.clone();
                let (relay_completion, mut relay_completion_rx) = oneshot::channel();
                drop(tokio::spawn(async move {
                    let result = match relay_observation.as_mut() {
                        Some(observation) => {
                            relay.run(&mut source, &mut sink, Some(observation.as_mut())).await
                        }
                        None => relay.run(&mut source, &mut sink, None).await,
                    };
                    if let Err(error) = result.as_ref() {
                        relay_errors.record(map_stream_request_runtime_error(error.kind()));
                        if let Some(health) = relay_health.as_ref() {
                            health.record_relay_error(error.kind());
                        }
                    }
                    let _ = relay_completion.send(result);
                }));

                let before_head = tokio::select! {
                    biased;
                    relay_result = &mut relay_completion_rx => {
                        Some(relay_result.map_err(|_| ForwardingError::Http)?)
                    }
                    published = &mut head_published_rx => {
                        published.map_err(|_| ForwardingError::Http)?;
                        None
                    }
                };
                if let Some(relay_result) = before_head {
                    match relay_result.map_err(|error| {
                        map_stream_request_error(error, &cancellation, &body_errors)
                    })? {
                        crate::StreamRequestRelayOutcome::Synthetic(response) => {
                            StreamRequestResponse::Synthetic(response)
                        }
                        crate::StreamRequestRelayOutcome::Forwarded(_) => {
                            let response_deadline = crate::capped_stage_deadline(
                                clock.as_ref(),
                                absolute_deadline,
                                plan.timeouts(),
                                ExecutionStage::ResponseHead,
                            )
                            .map_err(map_runtime_error)?;
                            with_deadline(
                                &cancellation,
                                Arc::clone(&clock),
                                response_deadline,
                                response_head_timeout_cause(response_deadline, absolute_deadline),
                                async {
                                    upstream_response_rx
                                        .await
                                        .map_err(|_| ForwardingError::Http)?
                                        .map(StreamRequestResponse::Upstream)
                                        .map_err(|_| {
                                            map_request_send_failure(&cancellation, &body_errors)
                                        })
                                },
                            )
                            .await?
                        }
                    }
                } else {
                    let response_deadline = crate::capped_stage_deadline(
                        clock.as_ref(),
                        absolute_deadline,
                        plan.timeouts(),
                        ExecutionStage::ResponseHead,
                    )
                    .map_err(map_runtime_error)?;
                    with_deadline(
                        &cancellation,
                        Arc::clone(&clock),
                        response_deadline,
                        response_head_timeout_cause(response_deadline, absolute_deadline),
                        async {
                            tokio::select! {
                                biased;
                                relay_result = &mut relay_completion_rx => {
                                    let relay_result = relay_result.map_err(|_| ForwardingError::Http)?;
                                    match relay_result.map_err(|error| {
                                        map_stream_request_error(error, &cancellation, &body_errors)
                                    })? {
                                        crate::StreamRequestRelayOutcome::Synthetic(_) => {
                                            Err(ForwardingError::Binding)
                                        }
                                        crate::StreamRequestRelayOutcome::Forwarded(_) => {
                                            upstream_response_rx.await
                                                .map_err(|_| ForwardingError::Http)?
                                                .map(StreamRequestResponse::Upstream)
                                                .map_err(|_| map_request_send_failure(&cancellation, &body_errors))
                                        }
                                    }
                                }
                                response = &mut upstream_response_rx => {
                                    response
                                        .map_err(|_| ForwardingError::Http)?
                                        .map(StreamRequestResponse::Upstream)
                                        .map_err(|_| map_request_send_failure(&cancellation, &body_errors))
                                }
                            }
                        },
                    )
                    .await?
                }
            } else {
                let response_deadline = crate::capped_stage_deadline(
                    clock.as_ref(),
                    absolute_deadline,
                    plan.timeouts(),
                    ExecutionStage::ResponseHead,
                )
                .map_err(map_runtime_error)?;
                with_deadline(
                    &cancellation,
                    Arc::clone(&clock),
                    response_deadline,
                    response_head_timeout_cause(response_deadline, absolute_deadline),
                    async {
                        if let Some(fence) = publication_fence.as_ref() {
                            fence.cross();
                        }
                        sender
                            .send_request(request)
                            .await
                            .map(StreamRequestResponse::Upstream)
                            .map_err(|_| map_request_send_failure(&cancellation, &body_errors))
                    },
                )
                .await?
            };
            Ok::<_, ForwardingError>(response)
        }
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        };
        let response = match response {
            StreamRequestResponse::Upstream(response) => response,
            StreamRequestResponse::Synthetic(response) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                let terminal = terminal.take().ok_or(ForwardingError::Binding)?;
                if let Some(observer) = observation.as_ref() {
                    observer.observe_local_response_once(&ForwardingLocalResponse::selected(
                        response.response().status(),
                    ));
                }
                return Ok(ForwardingExecutionOutcome::Synthetic {
                    response,
                    terminal,
                    observation,
                });
            }
        };
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
            && matches!(
                plan.route(),
                Route::GenericParent { .. } | Route::AclProxyParent { .. }
            )
            && matches!(plan.origin_security(), TransportSecurity::Cleartext)
        {
            let failure = classify_challenge(response.headers(), basic_configured);
            drop(response);
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(ForwardingError::ParentAuthentication(failure));
        }
        response_head_status.store(response.status().as_u16(), Ordering::Release);
        if response.status().is_informational() {
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(ForwardingError::Http);
        }
        let (parts, body) = response.into_parts();
        let head = match prepare_response_head(
            parts.version,
            parts.status.as_u16(),
            &parts.headers,
            &plan,
            &response_header_policy,
        ) {
            Ok(head) => head,
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        };
        let preparation = match ForwardingResponseBody::prepare(
            &body,
            plan.response(),
            Arc::clone(&clock),
            absolute_deadline,
        ) {
            Ok(preparation) => preparation.with_header_policy(response_header_policy),
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(map_runtime_error(error));
            }
        };
        let offered_admission = admission.take().ok_or(ForwardingError::Binding)?;
        let offered_retention = retention.take().ok_or(ForwardingError::Binding)?;
        let terminal = terminal.take().ok_or(ForwardingError::Binding)?;
        let source_attempt = observation.as_ref().map_or_else(
            || {
                SourceAttemptId::upstream(1)
                    .expect("the first upstream attempt identifier is valid")
            },
            |observer| observer.response_head(&head),
        );
        let response_observation = observation.clone();
        let body = ForwardingResponseBody::spawn(
            body,
            driver,
            preparation,
            observation,
            offered_admission,
            offered_retention,
            cancellation,
            terminal,
            Some(body_errors),
            downstream_abort,
        );
        Ok(ForwardingExecutionOutcome::Response(ForwardingResponse {
            head,
            source_attempt,
            state: ForwardingResponseState::Ordinary(body),
            observation: response_observation,
        }))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn send_upgrade(
        stream: BoxForwardingIo,
        request: Request<ForwardingRequestBody>,
        plan: Arc<ForwardingPlan>,
        observation: Option<SharedForwardingObservation>,
        admission: &mut Option<crate::ForwardingAdmission>,
        retention: &mut Option<crate::ForwardingRetention>,
        cancellation: ForwardingCancellation,
        terminal: &mut Option<crate::ForwardingTerminalOwner>,
        credentials: Option<ForwardingCredentialPublication>,
        upgrade_handshake: crate::upgrade_runtime::UpgradeHandshake,
        downstream_extension_headers: Vec<HeaderField>,
        downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
        parent_authentication: Option<ParentProxyAuthenticationHandle>,
        clock: Arc<dyn Clock>,
        absolute_deadline: u64,
        connect_deadline: u64,
        response_head_status: Arc<AtomicU16>,
    ) -> Result<ForwardingResponse, ForwardingError> {
        let response_header_policy = request.body().ingress_header_policy();
        let exact_remaining = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
            .and_then(|value| value.parse::<u64>().ok());
        let body_errors = RequestBodyErrorState::default();
        let (parts, body) = request.into_parts();
        let publication_fence = body.publication_fence();
        let body = RequestBodyErrorCapture::new(body, body_errors.clone());
        let (body, write_state) = UpgradeRequestBody::new(body, exact_remaining);
        let mut request = Request::from_parts(parts, body);
        let stream = UpgradeFlushTrackedIo::new(stream, Arc::clone(&write_state));
        let limits = response_trailer_limits(plan.as_ref())?;
        let (mut sender, driver) = with_deadline(
            &cancellation,
            Arc::clone(&clock),
            connect_deadline,
            connect_timeout_cause(connect_deadline, absolute_deadline),
            async move {
                let mut builder = http1::Builder::new();
                configure_http1_response_trailer_limits(&mut builder, limits);
                let (sender, connection) = builder
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| ForwardingError::Http)?;
                Ok((
                    sender,
                    ForwardingResponseDriver::spawn(connection.with_upgrades()),
                ))
            },
        )
        .await?;
        if let Some(credentials) = credentials {
            let publication = with_deadline(
                &cancellation,
                Arc::clone(&clock),
                absolute_deadline,
                crate::HttpTerminalCause::RequestTimeout,
                async {
                    credentials
                        .publish(&plan, &cancellation, request.headers_mut())
                        .await
                        .map_err(map_credential_error)
                },
            )
            .await;
            if let Err(error) = publication {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        }
        let basic_configured = parent_authentication
            .as_ref()
            .is_some_and(ParentProxyAuthenticationHandle::is_basic);
        if let Some(presentation) = parent_authentication
            && let Err(error) = presentation.publish(request.headers_mut())
        {
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(error);
        }
        if cancellation.is_cancelled() {
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(ForwardingError::Cancelled);
        }
        let mut request_extension_headers = match websocket_extension_headers(request.headers()) {
            Ok(headers) => headers,
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        };
        if upgrade_handshake.wire_redaction().is_some()
            || upgrade_handshake.message_processing_limits().is_some()
        {
            let had_extensions = !request_extension_headers.is_empty();
            if crate::upgrade_relay::apply_websocket_request_extension_policy(
                &mut request_extension_headers,
                upgrade_handshake.wire_redaction(),
                upgrade_handshake.message_processing_limits(),
            )
            .is_err()
            {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(ForwardingError::Upgrade);
            }
            if had_extensions && request_extension_headers.is_empty() {
                request.headers_mut().remove("sec-websocket-extensions");
            }
        }
        if matches!(upgrade_handshake.protocol(), UpgradePolicy::WebSocket)
            && !crate::upgrade_relay::websocket_extension_headers_unchanged_or_removed(
                &downstream_extension_headers,
                &request_extension_headers,
            )
        {
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(ForwardingError::Upgrade);
        }
        let response_deadline = crate::capped_stage_deadline(
            clock.as_ref(),
            absolute_deadline,
            plan.timeouts(),
            ExecutionStage::ResponseHead,
        );
        let response_deadline = match response_deadline {
            Ok(deadline) => deadline,
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(map_runtime_error(error));
            }
        };
        let mut response = match with_deadline(
            &cancellation,
            Arc::clone(&clock),
            response_deadline,
            response_head_timeout_cause(response_deadline, absolute_deadline),
            async {
                if let Some(fence) = publication_fence.as_ref() {
                    fence.cross();
                }
                sender
                    .send_request(request)
                    .await
                    .map_err(|_| map_request_send_failure(&cancellation, &body_errors))
            },
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        };
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
            && matches!(
                plan.route(),
                Route::GenericParent { .. } | Route::AclProxyParent { .. }
            )
            && matches!(plan.origin_security(), TransportSecurity::Cleartext)
        {
            let failure = classify_challenge(response.headers(), basic_configured);
            drop(response);
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(ForwardingError::ParentAuthentication(failure));
        }
        response_head_status.store(response.status().as_u16(), Ordering::Release);
        if response.status().as_u16() != 101 {
            if response.status().is_informational() {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(ForwardingError::Http);
            }
            let (parts, body) = response.into_parts();
            let head = match prepare_response_head(
                parts.version,
                parts.status.as_u16(),
                &parts.headers,
                &plan,
                &response_header_policy,
            ) {
                Ok(head) => head,
                Err(error) => {
                    let _ = driver
                        .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                        .await;
                    return Err(error);
                }
            };
            let preparation = match ForwardingResponseBody::prepare(
                &body,
                plan.response(),
                Arc::clone(&clock),
                absolute_deadline,
            ) {
                Ok(preparation) => preparation.with_header_policy(response_header_policy),
                Err(error) => {
                    let _ = driver
                        .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                        .await;
                    return Err(map_runtime_error(error));
                }
            };
            let admission = admission.take().ok_or(ForwardingError::Binding)?;
            let retention = retention.take().ok_or(ForwardingError::Binding)?;
            let terminal = terminal.take().ok_or(ForwardingError::Binding)?;
            let source_attempt = observation.as_ref().map_or_else(
                || {
                    SourceAttemptId::upstream(1)
                        .expect("the first upstream attempt identifier is valid")
                },
                |observer| observer.response_head(&head),
            );
            let response_observation = observation.clone();
            let body = ForwardingResponseBody::spawn(
                body,
                driver,
                preparation,
                observation,
                admission,
                retention,
                cancellation,
                terminal,
                Some(body_errors),
                downstream_abort,
            );
            return Ok(ForwardingResponse {
                head,
                source_attempt,
                observation: response_observation,
                state: ForwardingResponseState::Ordinary(body),
            });
        }
        if !write_state.request_flushed.load(Ordering::Acquire) {
            let _ = driver
                .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                .await;
            return Err(map_request_body_failure(
                &cancellation,
                &body_errors,
                ForwardingError::Upgrade,
            ));
        }
        let head = (|| {
            let expected = expected_upgrade_protocol(plan.upgrade())?;
            let raw_headers = neutral_headers(response.headers())?;
            let response_extension_headers = websocket_extension_headers(response.headers())?;
            let mut mutated =
                apply_header_mutation_batches(&raw_headers, plan.response_mutation_batches())
                    .map_err(|_| ForwardingError::Header)?;
            strip_owned_response_fields(&mut mutated, &response_header_policy);
            let head = ForwardingResponseHead::switching_protocols(
                neutral_version(response.version())?,
                response.status().as_u16(),
                mutated,
                &expected,
            )
            .map_err(map_runtime_error)?;
            Ok((head, response_extension_headers))
        })();
        let (head, response_extension_headers) = match head {
            Ok(head) => head,
            Err(error) => {
                let _ = driver
                    .abort_and_join(&cancellation, Arc::clone(&clock), absolute_deadline)
                    .await;
                return Err(error);
            }
        };
        let on_upgrade = hyper::upgrade::on(&mut response);
        drop(response);
        let offered_admission = admission.take().ok_or(ForwardingError::Binding)?;
        let offered_retention = retention.take().ok_or(ForwardingError::Binding)?;
        let terminal_owner = terminal.take().ok_or(ForwardingError::Binding)?;
        let source_attempt = observation.as_ref().map_or_else(
            || {
                SourceAttemptId::upstream(1)
                    .expect("the first upstream attempt identifier is valid")
            },
            |observer| observer.response_head(&head),
        );
        let response = ForwardingResponse {
            head,
            source_attempt,
            observation: observation.clone(),
            state: ForwardingResponseState::Upgrade(Box::new(PrivateUpstreamUpgrade {
                on_upgrade,
                driver,
                admission: offered_admission,
                retention: offered_retention,
                cancellation,
                terminal: terminal_owner,
                body_errors,
                observation,
                handshake: upgrade_handshake,
                downstream_extension_headers,
                request_extension_headers,
                response_extension_headers,
                downstream_abort,
                clock,
                absolute_deadline,
            })),
        };
        Ok(response)
    }
}

enum StreamRequestResponse {
    Upstream(http::Response<Incoming>),
    Synthetic(crate::HttpUnitSyntheticResponse),
}

const fn map_stream_request_runtime_error(
    kind: crate::StreamRequestRelayErrorKind,
) -> RuntimeError {
    match kind {
        crate::StreamRequestRelayErrorKind::RequestAtCapacity => {
            RuntimeError::BodyStorageCharge(BodyStorageChargeError::RequestCapacityExceeded)
        }
        crate::StreamRequestRelayErrorKind::StorageUnavailable => {
            RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable)
        }
        crate::StreamRequestRelayErrorKind::QuotaSubjectAtCapacity => {
            RuntimeError::BodyStorageCharge(BodyStorageChargeError::QuotaSubjectCapacityExceeded)
        }
        crate::StreamRequestRelayErrorKind::AtCapacity => {
            RuntimeError::BodyStorageCharge(BodyStorageChargeError::GlobalCapacityExceeded)
        }
        crate::StreamRequestRelayErrorKind::EncodedMessageTooLarge
        | crate::StreamRequestRelayErrorKind::DecodedMessageTooLarge => RuntimeError::LimitExceeded,
        crate::StreamRequestRelayErrorKind::Denied => RuntimeError::RequestRejected,
        crate::StreamRequestRelayErrorKind::DecisionDeadlineExceeded
        | crate::StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded => {
            RuntimeError::DeadlineExceeded
        }
        _ => RuntimeError::ServiceFailure,
    }
}

fn map_stream_request_error(
    error: crate::StreamRequestRelayError,
    cancellation: &ForwardingCancellation,
    body_errors: &RequestBodyErrorState,
) -> ForwardingError {
    match error.kind() {
        crate::StreamRequestRelayErrorKind::RequestAtCapacity => {
            ForwardingError::BodyStorageCharge(BodyStorageChargeError::RequestCapacityExceeded)
        }
        crate::StreamRequestRelayErrorKind::StorageUnavailable => {
            ForwardingError::BodyStorageCharge(BodyStorageChargeError::Unavailable)
        }
        crate::StreamRequestRelayErrorKind::QuotaSubjectAtCapacity => {
            ForwardingError::BodyStorageCharge(BodyStorageChargeError::QuotaSubjectCapacityExceeded)
        }
        crate::StreamRequestRelayErrorKind::AtCapacity => {
            ForwardingError::BodyStorageCharge(BodyStorageChargeError::GlobalCapacityExceeded)
        }
        crate::StreamRequestRelayErrorKind::EncodedMessageTooLarge
        | crate::StreamRequestRelayErrorKind::DecodedMessageTooLarge => {
            ForwardingError::RequestBodyTooLarge
        }
        crate::StreamRequestRelayErrorKind::Cancelled => ForwardingError::Cancelled,
        crate::StreamRequestRelayErrorKind::HeadCredentialFailed => ForwardingError::Credential,
        crate::StreamRequestRelayErrorKind::Denied => ForwardingError::PolicyDenied,
        crate::StreamRequestRelayErrorKind::InvalidEnvelopeFlags
        | crate::StreamRequestRelayErrorKind::IncompleteEnvelope
        | crate::StreamRequestRelayErrorKind::MessageCodingMismatch
        | crate::StreamRequestRelayErrorKind::MalformedCompressedMessage
        | crate::StreamRequestRelayErrorKind::InvalidDecision => ForwardingError::RequestRejected,
        crate::StreamRequestRelayErrorKind::DecisionDeadlineExceeded
        | crate::StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded => {
            ForwardingError::Timeout {
                cause: crate::HttpTerminalCause::RequestTimeout,
                deadline_millis: None,
            }
        }
        crate::StreamRequestRelayErrorKind::SourceFailed
        | crate::StreamRequestRelayErrorKind::InvalidSourceChunk => {
            map_request_body_failure(cancellation, body_errors, ForwardingError::Http)
        }
        crate::StreamRequestRelayErrorKind::SinkFailed
        | crate::StreamRequestRelayErrorKind::InternalFailure
        | crate::StreamRequestRelayErrorKind::HookFailed
        | crate::StreamRequestRelayErrorKind::PublicationContractViolation => ForwardingError::Http,
    }
}

const fn passive_connect_outcome(
    error: ForwardingError,
) -> Option<crate::endpoint_health::PassiveAttemptOutcome> {
    use crate::endpoint_health::{
        PassiveAttemptOutcome, PassiveEndpointFailure, PassiveIgnoredOutcome,
    };
    Some(match error {
        ForwardingError::Network | ForwardingError::Timeout { .. } => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Connect)
        }
        ForwardingError::Tls => PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Tls),
        ForwardingError::Cancelled => PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Client),
        _ => return None,
    })
}

fn passive_response_head_outcome(status: u16) -> crate::endpoint_health::PassiveAttemptOutcome {
    let status = crate::endpoint_health::PassiveResponseStatus::new(status)
        .expect("Hyper produces a checked HTTP response status");
    crate::endpoint_health::PassiveAttemptOutcome::ValidResponseHead(status)
}

const fn passive_tls_outcome(
    error: ForwardingTlsError,
) -> crate::endpoint_health::PassiveAttemptOutcome {
    use crate::endpoint_health::{
        PassiveAttemptOutcome, PassiveEndpointFailure, PassiveIgnoredOutcome,
    };
    match error {
        ForwardingTlsError::Cancelled => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Client)
        }
        ForwardingTlsError::Handshake | ForwardingTlsError::IncompatibleAlpn => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Tls)
        }
        ForwardingTlsError::SystemRoots
        | ForwardingTlsError::SnapshotRoots
        | ForwardingTlsError::ForeignSnapshot
        | ForwardingTlsError::AuthenticatedName
        | ForwardingTlsError::Configuration
        | ForwardingTlsError::CleartextHop
        | ForwardingTlsError::ProtocolDisabled => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::LocalAdmission)
        }
    }
}

const fn passive_pre_head_outcome(
    error: ForwardingError,
) -> crate::endpoint_health::PassiveAttemptOutcome {
    use crate::endpoint_health::{
        PassiveAttemptOutcome, PassiveEndpointFailure, PassiveIgnoredOutcome,
    };
    match error {
        ForwardingError::Http => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::HttpHandshake)
        }
        ForwardingError::Timeout { .. } => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::ResponseHeadTimeout)
        }
        ForwardingError::Network | ForwardingError::RequestRejected => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Connect)
        }
        ForwardingError::Tls => PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Tls),
        ForwardingError::Credential | ForwardingError::ParentAuthentication(_) => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Credential)
        }
        ForwardingError::RequestBodyTooLarge => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::RequestBody)
        }
        ForwardingError::Cancelled => PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Client),
        ForwardingError::Limit | ForwardingError::BodyStorageCharge(_) => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Capacity)
        }
        ForwardingError::Binding
        | ForwardingError::Header
        | ForwardingError::Upgrade
        | ForwardingError::PolicyDenied => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::LocalAdmission)
        }
    }
}

pub(crate) struct PreparedForwardingRequest {
    request: Request<ForwardingRequestBody>,
    is_upgrade: bool,
    downstream_extension_headers: Vec<HeaderField>,
}

pub(crate) struct ForwardingRequestPreparationResources<'a> {
    pub(crate) loop_marker: Option<crate::ForwardingLoopMarker>,
    pub(crate) upgrade_handshake: Option<&'a crate::upgrade_runtime::UpgradeHandshake>,
    pub(crate) publication_owner: Option<Box<dyn Send>>,
}

pub(crate) fn prepare_forwarding_request<E>(
    exchange: E,
    plan: &Arc<ForwardingPlan>,
    observation: Option<&SharedForwardingObservation>,
    admission: &crate::ForwardingAdmission,
    retention: &crate::ForwardingRetention,
    resources: ForwardingRequestPreparationResources<'_>,
) -> Result<PreparedForwardingRequest, ForwardingError>
where
    E: ForwardingRequestExchange + 'static,
{
    let ForwardingRequestPreparationResources {
        loop_marker,
        upgrade_handshake,
        publication_owner,
    } = resources;
    ForwardingResourceParts::validate_bindings(admission, retention, plan)
        .map_err(map_runtime_error)?;
    let is_upgrade = !matches!(plan.upgrade(), UpgradePolicy::Deny);
    if is_upgrade
        != upgrade_handshake.is_some_and(|handshake| {
            handshake.plan_binding() == plan.binding() && handshake.protocol() == plan.upgrade()
        })
    {
        return Err(ForwardingError::Binding);
    }
    let downstream_extension_headers = if is_upgrade {
        exchange
            .facts()
            .headers()
            .iter()
            .filter(|field| field.name().as_str() == "sec-websocket-extensions")
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    validate_declared_request_body_length(exchange.facts().body().framing(), plan)?;
    let prepared =
        build_request_head(&exchange, plan, observation, loop_marker, upgrade_handshake)?;
    let framing = exchange.facts().body().framing();
    let request_body =
        ForwardingRequestBody::new(exchange, observation.cloned(), publication_owner);
    let request = private_request(prepared, request_body, framing)?;
    Ok(PreparedForwardingRequest {
        request,
        is_upgrade,
        downstream_extension_headers,
    })
}

fn validate_declared_request_body_length(
    framing: BodyFraming,
    plan: &ForwardingPlan,
) -> Result<(), ForwardingError> {
    let BodyFraming::ContentLength(length) = framing else {
        return Ok(());
    };
    let limits = plan.request_body().limits();
    let source_limit = match plan.request_body().representation() {
        BodyRepresentation::PreservedContentCoded => limits.wire_bytes(),
        BodyRepresentation::CanonicalIdentity => limits.decoded_bytes(),
    };
    if length > source_limit {
        Err(ForwardingError::RequestBodyTooLarge)
    } else {
        Ok(())
    }
}

pub(crate) struct ConnectedForwardingExecution {
    stream: BoxForwardingIo,
    prepared: PreparedForwardingRequest,
    plan: Arc<ForwardingPlan>,
    observation: Option<SharedForwardingObservation>,
    admission: crate::ForwardingAdmission,
    retention: crate::ForwardingRetention,
    cancellation: ForwardingCancellation,
    terminal: crate::ForwardingTerminalOwner,
    credentials: Option<ForwardingCredentialPublication>,
    upgrade_handshake: Option<crate::upgrade_runtime::UpgradeHandshake>,
    downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    parent_authentication: Option<ParentProxyAuthenticationHandle>,
    clock: Arc<dyn Clock>,
    absolute_deadline: u64,
    connect_deadline: u64,
    response_head_status: Arc<AtomicU16>,
    request_stream_processing: Option<crate::StreamRequestAttachment>,
    request_stream_health: Option<StreamRequestHealth>,
}

impl ConnectedForwardingExecution {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new<S>(
        stream: S,
        prepared: PreparedForwardingRequest,
        plan: Arc<ForwardingPlan>,
        observation: Option<SharedForwardingObservation>,
        admission: crate::ForwardingAdmission,
        retention: crate::ForwardingRetention,
        cancellation: ForwardingCancellation,
        terminal: crate::ForwardingTerminalOwner,
        credentials: Option<ForwardingCredentialPublication>,
        upgrade_handshake: Option<crate::upgrade_runtime::UpgradeHandshake>,
        downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
        parent_authentication: Option<ParentProxyAuthenticationHandle>,
        clock: Arc<dyn Clock>,
        absolute_deadline: u64,
        connect_deadline: u64,
        response_head_status: Arc<AtomicU16>,
        request_stream_processing: Option<crate::StreamRequestAttachment>,
        request_stream_health: Option<StreamRequestHealth>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            stream: Box::new(stream),
            prepared,
            plan,
            observation,
            admission,
            retention,
            cancellation,
            terminal,
            credentials,
            upgrade_handshake,
            downstream_abort,
            parent_authentication,
            clock,
            absolute_deadline,
            connect_deadline,
            response_head_status,
            request_stream_processing,
            request_stream_health,
        }
    }
}

pub(crate) async fn execute_connected(
    input: ConnectedForwardingExecution,
) -> Result<ForwardingExecutionOutcome, ForwardingError> {
    let ConnectedForwardingExecution {
        stream,
        prepared,
        plan,
        observation,
        admission,
        retention,
        cancellation,
        terminal,
        credentials,
        upgrade_handshake,
        downstream_abort,
        parent_authentication,
        clock,
        absolute_deadline,
        connect_deadline,
        response_head_status,
        request_stream_processing,
        request_stream_health,
    } = input;
    let PreparedForwardingRequest {
        request,
        is_upgrade,
        downstream_extension_headers,
    } = prepared;
    let mut admission = Some(admission);
    let mut retention = Some(retention);
    let mut terminal = Some(terminal);
    let early_failure_observation = observation.clone();
    let execution = async {
        if is_upgrade {
            let upgrade_handshake = upgrade_handshake.ok_or(ForwardingError::Binding)?;
            if request_stream_processing.is_some() {
                return Err(ForwardingError::Binding);
            }
            return ForwardingExecutor::send_upgrade(
                stream,
                request,
                plan,
                observation,
                &mut admission,
                &mut retention,
                cancellation,
                &mut terminal,
                credentials,
                upgrade_handshake,
                downstream_extension_headers,
                downstream_abort,
                parent_authentication,
                Arc::clone(&clock),
                absolute_deadline,
                connect_deadline,
                Arc::clone(&response_head_status),
            )
            .await
            .map(ForwardingExecutionOutcome::Response);
        }
        let response = ForwardingExecutor::send_ordinary(
            stream,
            request,
            plan,
            observation,
            &mut admission,
            &mut retention,
            cancellation,
            &mut terminal,
            credentials,
            downstream_abort,
            parent_authentication,
            Arc::clone(&clock),
            absolute_deadline,
            connect_deadline,
            response_head_status,
            request_stream_processing,
            request_stream_health,
        )
        .await?;
        Ok(response)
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

struct RequestBodyErrorCapture<B> {
    inner: B,
    errors: RequestBodyErrorState,
}

impl<B> RequestBodyErrorCapture<B> {
    fn new(inner: B, errors: RequestBodyErrorState) -> Self {
        Self { inner, errors }
    }
}

impl<B: Body<Error = RuntimeError> + Unpin> Body for RequestBodyErrorCapture<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_frame(context).map(|event| {
            if let Some(Err(error)) = event.as_ref() {
                this.errors.record(*error);
            }
            event
        })
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct UpgradeRequestWriteState {
    source_complete: AtomicBool,
    request_flushed: AtomicBool,
}

impl UpgradeRequestWriteState {
    fn new(source_complete: bool) -> Self {
        Self {
            source_complete: AtomicBool::new(source_complete),
            request_flushed: AtomicBool::new(false),
        }
    }
}

struct UpgradeFlushTrackedIo<S> {
    inner: S,
    state: Arc<UpgradeRequestWriteState>,
}

impl<S> UpgradeFlushTrackedIo<S> {
    fn new(inner: S, state: Arc<UpgradeRequestWriteState>) -> Self {
        Self { inner, state }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UpgradeFlushTrackedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UpgradeFlushTrackedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(context, buffer);
        if matches!(result, Poll::Ready(Ok(written)) if written != 0) {
            this.state.request_flushed.store(false, Ordering::Release);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.state.request_flushed.store(
                this.state.source_complete.load(Ordering::Acquire),
                Ordering::Release,
            );
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(context, buffers);
        if matches!(result, Poll::Ready(Ok(written)) if written != 0) {
            this.state.request_flushed.store(false, Ordering::Release);
        }
        result
    }
}

struct UpgradeRequestBody<B> {
    inner: Pin<Box<B>>,
    state: Arc<UpgradeRequestWriteState>,
    exact_remaining: Option<u64>,
}

impl<B: Body> UpgradeRequestBody<B> {
    fn new(body: B, exact_remaining: Option<u64>) -> (Self, Arc<UpgradeRequestWriteState>) {
        let state = Arc::new(UpgradeRequestWriteState::new(body.is_end_stream()));
        (
            Self {
                inner: Box::pin(body),
                state: Arc::clone(&state),
                exact_remaining,
            },
            state,
        )
    }
}

impl<B: Body> Body for UpgradeRequestBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.inner.as_mut().poll_frame(context) {
            Poll::Ready(Some(Ok(frame))) if frame.is_data() => {
                let data = frame
                    .data_ref()
                    .expect("a frame identified as data exposes data");
                if let Some(remaining) = self.exact_remaining.as_mut() {
                    *remaining = remaining
                        .checked_sub(u64::try_from(data.remaining()).unwrap_or(u64::MAX))
                        .unwrap_or(u64::MAX);
                    if *remaining == 0 {
                        self.state.source_complete.store(true, Ordering::Release);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                self.state.source_complete.store(true, Ordering::Release);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.state.source_complete.store(true, Ordering::Release);
                Poll::Ready(None)
            }
            result => result,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.as_ref().size_hint()
    }
}

pub(crate) fn build_request_head(
    exchange: &dyn ForwardingRequestExchange,
    plan: &Arc<ForwardingPlan>,
    observation: Option<&SharedForwardingObservation>,
    loop_marker: Option<crate::ForwardingLoopMarker>,
    upgrade_handshake: Option<&crate::upgrade_runtime::UpgradeHandshake>,
) -> Result<PreparedRequestHead, ForwardingError> {
    let facts = exchange.facts();
    let Ok(mut headers) =
        apply_header_mutation_batches(facts.headers(), plan.request_mutation_batches())
    else {
        observe_request_head_preparation_failed(observation);
        return Err(ForwardingError::Header);
    };
    let upgrade_protocol = facts.upgrade().map(protocol_from_upgrade_intent);
    if let Some(handshake) = upgrade_handshake {
        if handshake.wire_redaction().is_some() || handshake.message_processing_limits().is_some() {
            crate::upgrade_relay::apply_websocket_request_extension_policy(
                &mut headers,
                handshake.wire_redaction(),
                handshake.message_processing_limits(),
            )
            .map_err(|_| ForwardingError::Upgrade)?;
        }
        if matches!(handshake.protocol(), UpgradePolicy::WebSocket)
            && !crate::upgrade_relay::websocket_extension_headers_unchanged_or_removed(
                facts.headers(),
                &headers,
            )
        {
            return Err(ForwardingError::Upgrade);
        }
    }
    if let Some(protocol) = &upgrade_protocol {
        headers.push(neutral_field("connection", b"upgrade")?);
        headers.push(neutral_field("upgrade", protocol.as_str().as_bytes())?);
    }
    let Ok(mut sanitized) = sanitize_request_head(facts.version(), facts.method().clone(), headers)
    else {
        observe_request_head_preparation_failed(observation);
        return Err(ForwardingError::Header);
    };
    if let Some(observer) = observation {
        let observed = ForwardingRequestHead::new(
            facts.method().clone(),
            facts.version(),
            sanitized.headers().to_vec(),
        );
        observer.request_head(&observed);
    }
    if let Some(marker) = loop_marker {
        let marker = marker
            .into_field_for(plan.as_ref())
            .map_err(map_runtime_error)?;
        sanitized
            .headers_mut()
            .retain(|field| field.name() != marker.name());
        sanitized.headers_mut().push(marker);
    }
    prepare_sanitized_head(sanitized, plan)
}

fn observe_request_head_preparation_failed(observation: Option<&SharedForwardingObservation>) {
    if let Some(observer) = observation {
        observer.request_head_preparation_failed();
    }
}

fn prepare_sanitized_head(
    sanitized: SanitizedRequestHead,
    plan: &ForwardingPlan,
) -> Result<PreparedRequestHead, ForwardingError> {
    match plan.upgrade() {
        UpgradePolicy::Deny => prepare_request_head(
            sanitized,
            plan.origin(),
            plan.route(),
            plan.origin_protocol(),
        ),
        UpgradePolicy::WebSocket | UpgradePolicy::Opaque(_) => prepare_upgrade_request_head(
            sanitized,
            plan.origin(),
            plan.route(),
            plan.origin_protocol(),
        ),
    }
    .map_err(|_| ForwardingError::Header)
}

fn private_request(
    prepared: PreparedRequestHead,
    body: ForwardingRequestBody,
    framing: BodyFraming,
) -> Result<Request<ForwardingRequestBody>, ForwardingError> {
    let (method, protocol, target, fields, _) = prepared.into_parts();
    let method =
        Method::from_bytes(method.as_str().as_bytes()).map_err(|_| ForwardingError::Header)?;
    let uri = target
        .rendered()
        .parse::<Uri>()
        .map_err(|_| ForwardingError::Header)?;
    let mut headers = HeaderMap::new();
    headers
        .try_reserve(fields.len())
        .map_err(|_| ForwardingError::Limit)?;
    for field in fields {
        let (name, value) = field.into_parts();
        let name = HeaderName::from_bytes(name.as_str().as_bytes())
            .map_err(|_| ForwardingError::Header)?;
        let value =
            HeaderValue::from_bytes(value.as_bytes()).map_err(|_| ForwardingError::Header)?;
        headers
            .try_append(name, value)
            .map_err(|_| ForwardingError::Limit)?;
    }
    if protocol == HttpProtocol::Http1 {
        match framing {
            BodyFraming::ContentLength(length) => {
                if headers.contains_key(http::header::TRANSFER_ENCODING) {
                    return Err(ForwardingError::Header);
                }
                headers.remove(http::header::CONTENT_LENGTH);
                headers.try_reserve(1).map_err(|_| ForwardingError::Limit)?;
                let rendered = length.to_string();
                headers
                    .try_insert(
                        http::header::CONTENT_LENGTH,
                        HeaderValue::from_bytes(rendered.as_bytes())
                            .map_err(|_| ForwardingError::Header)?,
                    )
                    .map_err(|_| ForwardingError::Limit)?;
            }
            BodyFraming::Chunked => {
                if headers.contains_key(http::header::TRANSFER_ENCODING)
                    || headers.contains_key(http::header::CONTENT_LENGTH)
                {
                    return Err(ForwardingError::Header);
                }
                headers.try_reserve(1).map_err(|_| ForwardingError::Limit)?;
                headers
                    .try_insert(
                        http::header::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    )
                    .map_err(|_| ForwardingError::Limit)?;
            }
            BodyFraming::Http2Stream => {
                if headers.contains_key(http::header::TRANSFER_ENCODING) {
                    return Err(ForwardingError::Header);
                }
                headers.remove(http::header::CONTENT_LENGTH);
                headers.try_reserve(1).map_err(|_| ForwardingError::Limit)?;
                headers
                    .try_insert(
                        http::header::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    )
                    .map_err(|_| ForwardingError::Limit)?;
            }
            BodyFraming::None => {}
        }
    }
    let private_bytes = headers.iter().try_fold(0_usize, |total, (name, value)| {
        total
            .checked_add(name.as_str().len())?
            .checked_add(value.as_bytes().len())
    });
    crate::validate_header_projection(headers.len(), private_bytes.ok_or(ForwardingError::Limit)?)
        .map_err(|_| ForwardingError::Limit)?;
    let mut request = Request::new(body);
    *request.method_mut() = method;
    *request.version_mut() = match protocol {
        HttpProtocol::Http1 => Version::HTTP_11,
        HttpProtocol::Http2 => Version::HTTP_2,
    };
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok(request)
}

fn prepare_response_head(
    version: Version,
    status: u16,
    headers: &HeaderMap,
    plan: &ForwardingPlan,
    header_policy: &crate::HttpIngressHeaderPolicy,
) -> Result<ForwardingResponseHead, ForwardingError> {
    let version = neutral_version(version)?;
    let raw = neutral_headers(headers)?;
    let sanitized = sanitize_response_headers(raw).map_err(|_| ForwardingError::Header)?;
    let mutated = apply_header_mutation_batches(&sanitized, plan.response_mutation_batches())
        .map_err(|_| ForwardingError::Header)?;
    let mut sanitized = sanitize_response_headers(mutated).map_err(|_| ForwardingError::Header)?;
    strip_owned_response_fields(&mut sanitized, header_policy);
    ForwardingResponseHead::ordinary(version, status, sanitized).map_err(map_runtime_error)
}

fn strip_owned_response_fields(
    fields: &mut Vec<HeaderField>,
    policy: &crate::HttpIngressHeaderPolicy,
) {
    fields.retain(|field| !policy.owns(field.name().as_str()));
}

fn neutral_headers(headers: &HeaderMap) -> Result<Vec<HeaderField>, ForwardingError> {
    headers
        .iter()
        .map(|(name, value)| neutral_field(name.as_str(), value.as_bytes()))
        .collect()
}

fn websocket_extension_headers(headers: &HeaderMap) -> Result<Vec<HeaderField>, ForwardingError> {
    headers
        .get_all("sec-websocket-extensions")
        .iter()
        .map(|value| neutral_field("sec-websocket-extensions", value.as_bytes()))
        .collect()
}

fn neutral_field(name: &str, value: &[u8]) -> Result<HeaderField, ForwardingError> {
    Ok(HeaderField::new(
        http_access_types::HeaderName::new(name.to_owned()).map_err(|_| ForwardingError::Header)?,
        http_access_types::HeaderValue::new(value.to_vec()).map_err(|_| ForwardingError::Header)?,
    ))
}

fn protocol_from_upgrade_intent(intent: &UpgradeIntent) -> UpgradeProtocol {
    match intent {
        UpgradeIntent::WebSocket => UpgradeProtocol::new("websocket")
            .expect("the canonical WebSocket protocol is a checked token"),
        UpgradeIntent::Other(protocol) => protocol.clone(),
    }
}

fn expected_upgrade_protocol(policy: &UpgradePolicy) -> Result<UpgradeProtocol, ForwardingError> {
    match policy {
        UpgradePolicy::Deny => Err(ForwardingError::Upgrade),
        UpgradePolicy::WebSocket => {
            UpgradeProtocol::new("websocket").map_err(|_| ForwardingError::Upgrade)
        }
        UpgradePolicy::Opaque(protocol) => Ok(protocol.clone()),
    }
}

fn neutral_version(version: Version) -> Result<HttpVersion, ForwardingError> {
    match version {
        Version::HTTP_10 => Ok(HttpVersion::Http10),
        Version::HTTP_11 => Ok(HttpVersion::Http11),
        Version::HTTP_2 => Ok(HttpVersion::Http2),
        _ => Err(ForwardingError::Http),
    }
}

fn response_trailer_limits(
    plan: &ForwardingPlan,
) -> Result<ResponseTrailerLimits, ForwardingError> {
    let limits = plan.response().limits();
    let trailer_headers =
        usize::try_from(limits.trailer_count()).map_err(|_| ForwardingError::Limit)?;
    let trailer_bytes = usize::try_from(
        plan.response()
            .trailer_ingestion_bytes()
            .map_err(|_| ForwardingError::Limit)?,
    )
    .map_err(|_| ForwardingError::Limit)?;
    let h2_header_list_bytes = plan
        .response()
        .h2_response_header_list_bytes()
        .map_err(|_| ForwardingError::Limit)?;
    Ok(ResponseTrailerLimits {
        headers: trailer_headers,
        bytes: trailer_bytes,
        h2_header_list_bytes,
    })
}

fn configure_http1_response_trailer_limits(
    builder: &mut http1::Builder,
    limits: ResponseTrailerLimits,
) {
    builder
        .max_response_trailer_headers(limits.headers)
        .max_response_trailer_bytes(limits.bytes);
}

async fn establish_origin_connection<B>(
    stream: BoxForwardingIo,
    protocol: HttpProtocol,
    limits: ResponseTrailerLimits,
) -> Result<(OriginRequestSender<B>, ForwardingResponseDriver), ForwardingError>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if protocol == HttpProtocol::Http2 {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        let mut builder = http2::Builder::new(executor);
        builder.max_header_list_size(limits.h2_header_list_bytes);
        let (sender, connection) = builder
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ForwardingError::Http)?;
        Ok((
            OriginRequestSender::Http2(sender),
            ForwardingResponseDriver::spawn_h2(connection, task_set),
        ))
    } else {
        let mut builder = http1::Builder::new();
        configure_http1_response_trailer_limits(&mut builder, limits);
        let (sender, connection) = builder
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| ForwardingError::Http)?;
        Ok((
            OriginRequestSender::Http1(sender),
            ForwardingResponseDriver::spawn(connection),
        ))
    }
}

async fn probe_response_head(
    stream: BoxForwardingIo,
    input: &EndpointProbeInput,
    authentication: Option<&EndpointProbeAuthentication>,
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
) -> Result<u16, EndpointProbeFailureCategory> {
    let authority = input
        .endpoint()
        .upstream_authority()
        .expect("checked endpoint probe input carries upstream authority")
        .host()
        .as_str();
    let uri = match input.protocol() {
        HttpProtocol::Http1 => input.path().to_owned(),
        HttpProtocol::Http2 => format!(
            "{}://{}{}",
            input.endpoint().transport().scheme().as_str(),
            authority,
            input.path()
        ),
    }
    .parse::<Uri>()
    .map_err(|_| EndpointProbeFailureCategory::Binding)?;
    let mut request = Request::new(Empty::<bytes::Bytes>::new());
    *request.method_mut() = Method::GET;
    *request.version_mut() = match input.protocol() {
        HttpProtocol::Http1 => Version::HTTP_11,
        HttpProtocol::Http2 => Version::HTTP_2,
    };
    *request.uri_mut() = uri;
    if input.protocol() == HttpProtocol::Http1 {
        request.headers_mut().insert(
            http::header::HOST,
            HeaderValue::from_str(authority).map_err(|_| EndpointProbeFailureCategory::Binding)?,
        );
    }

    let (mut sender, driver) = with_probe_category_deadline(
        cancellation,
        Arc::clone(&clock),
        absolute_deadline_millis,
        async move {
            if input.protocol() == HttpProtocol::Http2 {
                let (executor, task_set) = H2StreamExecutor::new_unscoped();
                let mut builder = http2::Builder::new(executor);
                builder.max_header_list_size(ENDPOINT_PROBE_MAX_RESPONSE_HEAD_BYTES_U32);
                let (sender, connection) = builder
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| EndpointProbeFailureCategory::HttpHandshake)?;
                Ok((
                    OriginRequestSender::Http2(sender),
                    ForwardingResponseDriver::spawn_h2(connection, task_set),
                ))
            } else {
                let mut builder = http1::Builder::new();
                builder
                    .max_headers(ENDPOINT_PROBE_MAX_RESPONSE_HEADERS)
                    .max_buf_size(ENDPOINT_PROBE_MAX_RESPONSE_HEAD_BYTES);
                let (sender, connection) = builder
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| EndpointProbeFailureCategory::HttpHandshake)?;
                Ok((
                    OriginRequestSender::Http1(sender),
                    ForwardingResponseDriver::spawn(connection),
                ))
            }
        },
    )
    .await?;
    // No sensitive header is constructed until TLS and the exact HTTP handshake
    // have succeeded. The input is a new fixed GET, never an application request.
    if let Some(authentication) = authentication
        && let Err(category) = publish_probe_authentication(authentication, request.headers_mut())
    {
        let _ = driver
            .abort_and_join(cancellation, clock, absolute_deadline_millis)
            .await;
        return Err(category);
    }
    let response = with_probe_category_deadline(
        cancellation,
        Arc::clone(&clock),
        absolute_deadline_millis,
        async {
            sender
                .send_request(request)
                .await
                .map_err(|_| EndpointProbeFailureCategory::ResponseHead)
        },
    )
    .await;
    let status = match response {
        Ok(response) => response.status().as_u16(),
        Err(category) => {
            let _ = driver
                .abort_and_join(cancellation, clock, absolute_deadline_millis)
                .await;
            return Err(category);
        }
    };
    let _ = driver
        .abort_and_join(cancellation, clock, absolute_deadline_millis)
        .await;
    Ok(status)
}

fn publish_probe_authentication(
    authentication: &EndpointProbeAuthentication,
    headers: &mut HeaderMap,
) -> Result<(), EndpointProbeFailureCategory> {
    headers
        .try_reserve(authentication.credentials.len())
        .map_err(|_| EndpointProbeFailureCategory::Limit)?;
    for credential in &authentication.credentials {
        let name = HeaderName::from_bytes(credential_destination_name(credential).as_bytes())
            .map_err(|_| EndpointProbeFailureCategory::Binding)?;
        let mut value = Zeroizing::new(Vec::new());
        value
            .try_reserve_exact(credential.retained_secret_bytes())
            .map_err(|_| EndpointProbeFailureCategory::Limit)?;
        credential.expose(|bytes| value.extend_from_slice(bytes));
        let owner = SensitiveHeaderValueOwner(value);
        let mut value = HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(owner))
            .map_err(|_| EndpointProbeFailureCategory::Binding)?;
        value.set_sensitive(true);
        if headers
            .try_insert(name, value)
            .map_err(|_| EndpointProbeFailureCategory::Limit)?
            .is_some()
        {
            return Err(EndpointProbeFailureCategory::Binding);
        }
    }
    Ok(())
}

async fn with_probe_category_deadline<T, F>(
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    future: F,
) -> Result<T, EndpointProbeFailureCategory>
where
    F: Future<Output = Result<T, EndpointProbeFailureCategory>>,
{
    if cancellation.is_cancelled() {
        return Err(EndpointProbeFailureCategory::Cancelled);
    }
    if clock.monotonic_millis() >= absolute_deadline_millis {
        return Err(EndpointProbeFailureCategory::Timeout);
    }
    let cancelled = cancellation.cancelled();
    let deadline = clock.sleep_until(absolute_deadline_millis);
    tokio::pin!(future);
    tokio::pin!(cancelled);
    tokio::pin!(deadline);
    tokio::select! {
        biased;
        () = &mut cancelled => Err(EndpointProbeFailureCategory::Cancelled),
        () = &mut deadline => Err(EndpointProbeFailureCategory::Timeout),
        result = &mut future => {
            if cancellation.is_cancelled() {
                Err(EndpointProbeFailureCategory::Cancelled)
            } else {
                result
            }
        }
    }
}

async fn with_probe_network_deadline<T, F>(
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    future: F,
) -> Result<T, EndpointProbeFailureCategory>
where
    F: Future<Output = Result<T, ForwardingNetworkError>>,
{
    with_probe_category_deadline(cancellation, clock, absolute_deadline_millis, async {
        future.await.map_err(map_probe_network_error)
    })
    .await
}

async fn with_probe_tls_deadline<T, F>(
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    future: F,
) -> Result<T, EndpointProbeFailureCategory>
where
    F: Future<Output = Result<T, ForwardingTlsError>>,
{
    with_probe_category_deadline(cancellation, clock, absolute_deadline_millis, async {
        future.await.map_err(|error| match error {
            ForwardingTlsError::Cancelled => EndpointProbeFailureCategory::Cancelled,
            ForwardingTlsError::ForeignSnapshot | ForwardingTlsError::Configuration => {
                EndpointProbeFailureCategory::Binding
            }
            ForwardingTlsError::ProtocolDisabled => EndpointProbeFailureCategory::Binding,
            ForwardingTlsError::SystemRoots
            | ForwardingTlsError::SnapshotRoots
            | ForwardingTlsError::AuthenticatedName
            | ForwardingTlsError::CleartextHop
            | ForwardingTlsError::Handshake
            | ForwardingTlsError::IncompatibleAlpn => EndpointProbeFailureCategory::Tls,
        })
    })
    .await
}

const fn map_probe_network_error(error: ForwardingNetworkError) -> EndpointProbeFailureCategory {
    match error {
        ForwardingNetworkError::Cancelled => EndpointProbeFailureCategory::Cancelled,
        ForwardingNetworkError::DeadlineExceeded => EndpointProbeFailureCategory::Timeout,
        ForwardingNetworkError::ResolutionFailed => EndpointProbeFailureCategory::Resolution,
        ForwardingNetworkError::ProtectedDestination | ForwardingNetworkError::ReservedControl => {
            EndpointProbeFailureCategory::Destination
        }
        ForwardingNetworkError::ConnectionFailed => EndpointProbeFailureCategory::Connect,
        ForwardingNetworkError::LimitExceeded => EndpointProbeFailureCategory::Limit,
        ForwardingNetworkError::BindingMismatch
        | ForwardingNetworkError::InvalidFacts
        | ForwardingNetworkError::InvalidTarget => EndpointProbeFailureCategory::Binding,
    }
}

fn parent_connect_request(
    origin: &http_access_types::CanonicalUrl,
) -> Result<Request<Empty<bytes::Bytes>>, ForwardingError> {
    let authority = origin.authority().connect_authority();
    let uri = authority
        .parse::<Uri>()
        .map_err(|_| ForwardingError::Header)?;
    let host = HeaderValue::from_str(authority).map_err(|_| ForwardingError::Header)?;
    Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_11)
        .uri(uri)
        .header(http::header::HOST, host)
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|_| ForwardingError::Header)
}

#[allow(clippy::too_many_arguments)]
async fn establish_parent_tunnel(
    stream: BoxForwardingIo,
    origin: &http_access_types::CanonicalUrl,
    presentation: Option<&ParentProxyAuthenticationHandle>,
    basic_configured: bool,
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    connect_deadline: u64,
    timeout_cause: crate::HttpTerminalCause,
) -> Result<TokioIo<hyper::upgrade::Upgraded>, ForwardingError> {
    let mut request = parent_connect_request(origin)?;
    // A parent CONNECT response is tunnel setup, not a product response body.
    // Reject response trailers instead of applying unrelated product defaults.
    let mut builder = http1::Builder::new();
    configure_http1_response_trailer_limits(
        &mut builder,
        ResponseTrailerLimits {
            headers: 0,
            bytes: 0,
            h2_header_list_bytes: 0,
        },
    );
    let (mut sender, connection) = with_deadline(
        cancellation,
        Arc::clone(&clock),
        connect_deadline,
        timeout_cause,
        async move {
            builder
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|_| ForwardingError::Http)
        },
    )
    .await?;
    let driver = ForwardingResponseDriver::spawn(connection.with_upgrades());
    if let Some(presentation) = presentation
        && let Err(error) = presentation.publish(request.headers_mut())
    {
        let _ = driver
            .abort_and_join(cancellation, Arc::clone(&clock), connect_deadline)
            .await;
        return Err(error);
    }
    if cancellation.is_cancelled() {
        let _ = driver
            .abort_and_join(cancellation, Arc::clone(&clock), connect_deadline)
            .await;
        return Err(ForwardingError::Cancelled);
    }
    let response = with_deadline(
        cancellation,
        Arc::clone(&clock),
        connect_deadline,
        timeout_cause,
        async move {
            sender
                .send_request(request)
                .await
                .map_err(|_| ForwardingError::Http)
        },
    )
    .await;
    let mut response = match response {
        Ok(response) => response,
        Err(error) => {
            let _ = driver
                .abort_and_join(cancellation, Arc::clone(&clock), connect_deadline)
                .await;
            return Err(error);
        }
    };
    if !response.status().is_success() {
        let error = if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            ForwardingError::ParentAuthentication(classify_challenge(
                response.headers(),
                basic_configured,
            ))
        } else {
            ForwardingError::Network
        };
        // Never drain an untrusted challenge body before retrying.
        drop(response);
        let _ = driver
            .abort_and_join(cancellation, Arc::clone(&clock), connect_deadline)
            .await;
        return Err(error);
    }
    let upgraded = with_deadline(
        cancellation,
        Arc::clone(&clock),
        connect_deadline,
        timeout_cause,
        async {
            hyper::upgrade::on(&mut response)
                .await
                .map_err(|_| ForwardingError::Http)
        },
    )
    .await;
    let upgraded = match upgraded {
        Ok(upgraded) => upgraded,
        Err(error) => {
            let _ = driver
                .abort_and_join(cancellation, Arc::clone(&clock), connect_deadline)
                .await;
            return Err(error);
        }
    };
    join_response_driver(driver, cancellation, clock, connect_deadline, None).await?;
    Ok(TokioIo::new(upgraded))
}

pub(crate) async fn with_deadline<T, F>(
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    deadline_millis: u64,
    timeout_cause: crate::HttpTerminalCause,
    future: F,
) -> Result<T, ForwardingError>
where
    F: Future<Output = Result<T, ForwardingError>>,
{
    if cancellation.is_cancelled() {
        return Err(ForwardingError::Cancelled);
    }
    let cancelled = cancellation.cancelled();
    let deadline = clock.sleep_until(deadline_millis);
    tokio::pin!(cancelled);
    tokio::pin!(deadline);
    tokio::pin!(future);
    tokio::select! {
        biased;
        () = &mut cancelled => Err(ForwardingError::Cancelled),
        () = &mut deadline => Err(ForwardingError::Timeout {
            cause: timeout_cause,
            deadline_millis: Some(deadline_millis),
        }),
        result = &mut future => {
            if cancellation.is_cancelled() {
                Err(ForwardingError::Cancelled)
            } else {
                result
            }
        }
    }
}

pub(crate) const fn response_head_timeout_cause(
    deadline_millis: u64,
    absolute_deadline_millis: u64,
) -> crate::HttpTerminalCause {
    if deadline_millis >= absolute_deadline_millis {
        crate::HttpTerminalCause::RequestTimeout
    } else {
        crate::HttpTerminalCause::ResponseHeadTimeout
    }
}

pub(crate) const fn connect_timeout_cause(
    deadline_millis: u64,
    absolute_deadline_millis: u64,
) -> crate::HttpTerminalCause {
    if deadline_millis >= absolute_deadline_millis {
        crate::HttpTerminalCause::RequestTimeout
    } else {
        crate::HttpTerminalCause::ConnectTimeout
    }
}

pub(crate) async fn finish_early_terminal(
    terminal: &mut Option<crate::ForwardingTerminalOwner>,
    observation: Option<&SharedForwardingObservation>,
    error: ForwardingError,
    clock: Arc<dyn Clock>,
) {
    if let Some(lifecycle) = terminal
        .as_mut()
        .and_then(crate::ForwardingTerminalOwner::take_lifecycle)
    {
        match error {
            ForwardingError::Timeout {
                cause,
                deadline_millis: Some(deadline_millis),
            } => lifecycle.close_at(cause, deadline_millis),
            _ => lifecycle.close(http_terminal_cause(error)),
        }
    }
    let Some(mut terminal) = terminal.take() else {
        return;
    };
    if let Some(observer) = observation {
        observer.note_listener_failure(if error == ForwardingError::Cancelled {
            crate::ForwardingDeliveryOutcome::DownstreamCancelled
        } else {
            crate::ForwardingDeliveryOutcome::DeliveryFailed
        });
        let response = local_failure_response(error);
        observer.observe_local_response_once(&response);
        // The downstream is gone: nothing can be delivered, so the exchange's
        // delivery terminal is known here with local provenance.
        if error == ForwardingError::Cancelled {
            observer.delivery_complete(crate::ForwardingDeliveryOutcome::DownstreamCancelled);
        }
    }
    let outcome = if error == ForwardingError::Cancelled {
        crate::ForwardingTerminalOutcome::Cancelled
    } else {
        crate::ForwardingTerminalOutcome::Failed
    };
    let Ok(mut finish) = terminal.begin_finish(outcome) else {
        return;
    };
    let cleanup_deadline = clock
        .monotonic_millis()
        .saturating_add(EARLY_TERMINAL_FINISH_MILLIS);
    let mut deadline = clock.sleep_until(cleanup_deadline);
    tokio::select! {
        biased;
        result = &mut finish => {
            if result.is_ok() {
                terminal.complete();
            }
        },
        () = &mut deadline => {}
    }
}

const fn http_terminal_cause(error: ForwardingError) -> crate::HttpTerminalCause {
    match error {
        ForwardingError::Timeout { cause, .. } => cause,
        ForwardingError::Cancelled => crate::HttpTerminalCause::Cancelled,
        ForwardingError::ParentAuthentication(failure) => {
            crate::HttpTerminalCause::ParentAuthentication(failure)
        }
        ForwardingError::Network | ForwardingError::Tls | ForwardingError::Http => {
            crate::HttpTerminalCause::UpstreamError
        }
        ForwardingError::Limit | ForwardingError::BodyStorageCharge(_) => {
            crate::HttpTerminalCause::ResourceRejected
        }
        ForwardingError::RequestBodyTooLarge
        | ForwardingError::RequestRejected
        | ForwardingError::PolicyDenied => crate::HttpTerminalCause::RequestRejected,
        ForwardingError::Binding
        | ForwardingError::Header
        | ForwardingError::Credential
        | ForwardingError::Upgrade => crate::HttpTerminalCause::LocalError,
    }
}

pub(crate) const fn local_failure_response(error: ForwardingError) -> ForwardingLocalResponse {
    match error {
        ForwardingError::BodyStorageCharge(
            BodyStorageChargeError::QuotaSubjectCapacityExceeded,
        ) => ForwardingLocalResponse::new(429, "service busy\n"),
        ForwardingError::BodyStorageCharge(
            BodyStorageChargeError::GlobalCapacityExceeded
            | BodyStorageChargeError::RequestCapacityExceeded
            | BodyStorageChargeError::Unavailable,
        )
        | ForwardingError::Cancelled => ForwardingLocalResponse::new(503, "service unavailable\n"),
        ForwardingError::Timeout { .. } => ForwardingLocalResponse::new(504, "request timed out\n"),
        ForwardingError::RequestRejected
        | ForwardingError::ParentAuthentication(_)
        | ForwardingError::Network
        | ForwardingError::Tls
        | ForwardingError::Http => ForwardingLocalResponse::new(502, "upstream failed\n"),
        ForwardingError::PolicyDenied => ForwardingLocalResponse::new(403, "request denied\n"),
        ForwardingError::RequestBodyTooLarge => {
            ForwardingLocalResponse::new(413, "request failed\n")
        }
        ForwardingError::Binding
        | ForwardingError::Header
        | ForwardingError::Credential
        | ForwardingError::Upgrade
        | ForwardingError::Limit => ForwardingLocalResponse::new(500, "request failed\n"),
    }
}

pub(crate) fn map_network_error(error: ForwardingNetworkError) -> ForwardingError {
    match error {
        ForwardingNetworkError::Cancelled => ForwardingError::Cancelled,
        ForwardingNetworkError::DeadlineExceeded => ForwardingError::Timeout {
            cause: crate::HttpTerminalCause::RequestTimeout,
            deadline_millis: None,
        },
        ForwardingNetworkError::BindingMismatch => ForwardingError::Binding,
        ForwardingNetworkError::LimitExceeded => ForwardingError::Limit,
        ForwardingNetworkError::InvalidFacts | ForwardingNetworkError::InvalidTarget => {
            ForwardingError::Binding
        }
        ForwardingNetworkError::ReservedControl | ForwardingNetworkError::ProtectedDestination => {
            ForwardingError::RequestRejected
        }
        ForwardingNetworkError::ResolutionFailed | ForwardingNetworkError::ConnectionFailed => {
            ForwardingError::Network
        }
    }
}

pub(crate) fn map_tls_error(error: ForwardingTlsError) -> ForwardingError {
    match error {
        ForwardingTlsError::Cancelled => ForwardingError::Cancelled,
        ForwardingTlsError::ForeignSnapshot => ForwardingError::Binding,
        _ => ForwardingError::Tls,
    }
}

pub(crate) fn map_credential_error(error: CredentialError) -> ForwardingError {
    if error == CredentialError::Cancelled {
        ForwardingError::Cancelled
    } else {
        ForwardingError::Credential
    }
}

pub(crate) fn map_runtime_error(error: RuntimeError) -> ForwardingError {
    match error {
        RuntimeError::BindingMismatch | RuntimeError::ForeignSnapshot => ForwardingError::Binding,
        RuntimeError::Cancelled => ForwardingError::Cancelled,
        RuntimeError::DeadlineExceeded => ForwardingError::Timeout {
            cause: crate::HttpTerminalCause::RequestTimeout,
            deadline_millis: None,
        },
        RuntimeError::RequestBodyIdleDeadlineExceeded => ForwardingError::Timeout {
            cause: crate::HttpTerminalCause::RequestBodyIdleTimeout,
            deadline_millis: None,
        },
        RuntimeError::LimitExceeded => ForwardingError::Limit,
        RuntimeError::BodyStorageCharge(error) => ForwardingError::BodyStorageCharge(error),
        RuntimeError::CredentialPublicationFailed => ForwardingError::Credential,
        _ => ForwardingError::Http,
    }
}

async fn join_response_driver(
    driver: ForwardingResponseDriver,
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn Clock>,
    deadline_millis: u64,
    body_errors: Option<&RequestBodyErrorState>,
) -> Result<(), ForwardingError> {
    driver
        .join(cancellation, clock, deadline_millis)
        .await
        .map_err(|error| {
            if cancellation.is_cancelled() {
                ForwardingError::Cancelled
            } else if let Some(body_error) = body_errors.and_then(RequestBodyErrorState::take) {
                map_runtime_error(body_error)
            } else {
                map_runtime_error(error)
            }
        })
}

fn map_request_send_failure(
    cancellation: &ForwardingCancellation,
    body_errors: &RequestBodyErrorState,
) -> ForwardingError {
    map_request_body_failure(cancellation, body_errors, ForwardingError::Http)
}

fn map_request_body_failure(
    cancellation: &ForwardingCancellation,
    body_errors: &RequestBodyErrorState,
    fallback: ForwardingError,
) -> ForwardingError {
    if cancellation.is_cancelled() {
        ForwardingError::Cancelled
    } else {
        body_errors.take().map_or(fallback, |error| match error {
            RuntimeError::LimitExceeded => ForwardingError::RequestBodyTooLarge,
            error => map_runtime_error(error),
        })
    }
}

#[cfg(test)]
#[allow(clippy::large_futures)]
mod tests {
    #[cfg(feature = "dev-harness")]
    mod parent_proxy_auth_tests {
        include!("parent_proxy_auth_tests.rs");
    }
    mod transport_path_tests {
        include!("transport_path_tests.rs");
    }

    #[cfg(feature = "dev-harness")]
    mod endpoint_probe_auth_tests {
        include!("endpoint_probe_auth_tests.rs");
    }
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[cfg(feature = "dev-harness")]
    use base64::Engine as _;
    use credential_core::{
        BoxCredentialFuture, CredentialAllocationClass, CredentialBatchReservation,
        CredentialBufferContext, CredentialBufferError, CredentialDescriptor, CredentialError,
        CredentialExactBuffer, CredentialLimits, CredentialProfile, CredentialProgram,
        CredentialPurpose, CredentialRequestSession, CredentialResolutionRequest,
        CredentialResolver, CredentialResourceProjection, ResolvedCredential,
    };
    use http_access_redaction::{
        PreparedRedactionSnapshot, RedactionLimits, RedactionProfile, RedactionProfileSpec,
        RedactionRuleSpec, RedactionSnapshot, RedactionSnapshotSpec, RulePayloads,
    };
    #[cfg(feature = "dev-harness")]
    use http_access_types::ClientTlsIntent;
    use http_access_types::{
        AllowedForwardingRouteSet, BodyFraming, BodyLimits, BodyMetadata, BodyRepresentation,
        CanonicalAuthority, CanonicalHost, CanonicalUrl, CredentialMutation, CredentialRef,
        DecisionProvenance, DecisionReason, DecisionReasonCategory, DirectConnectEndpoint,
        DirectEndpointId, DirectEndpointTransport, DirectEndpointUpstreamAuthority,
        EffectivePolicy, ForwardingPlanInput, HeaderField, HeaderMutation, HeaderMutationBatch,
        HeaderMutationCondition, HeaderName as AccessHeaderName, HttpMethod, HttpProtocol,
        HttpScheme, HttpVersion, IngressMode, PolicyGeneration, PolicyHeaderFacts, RedactionRef,
        RedirectPolicy, RequestBodyPolicy, ResponsePolicy, Route, SnapshotIdentity, StableId,
        StageTimeouts, TrailerPolicy, TransportSecurity, UpgradeIntent, UpgradePolicy,
        UpgradeProtocol,
    };
    #[cfg(feature = "dev-harness")]
    use http_access_types::{
        EndpointDistributionPolicy, EndpointDistributionPolicyId, EndpointDistributionUnavailable,
        EndpointMemberWeight, EndpointPool, EndpointPoolId, EndpointPoolMember,
        SelectedDirectEndpoint,
    };

    #[test]
    fn passive_response_head_outcome_preserves_exact_upstream_status() {
        assert_eq!(
            passive_response_head_outcome(503),
            crate::endpoint_health::PassiveAttemptOutcome::ValidResponseHead(
                crate::endpoint_health::PassiveResponseStatus::new(503).unwrap(),
            )
        );
    }

    #[test]
    fn request_stream_health_separates_local_source_and_transport_failures() {
        use crate::endpoint_health::{
            PassiveAttemptOutcome, PassiveEndpointFailure, PassiveIgnoredOutcome,
        };

        for (kind, expected) in [
            (
                crate::StreamRequestRelayErrorKind::Denied,
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::LocalAdmission),
            ),
            (
                crate::StreamRequestRelayErrorKind::SourceFailed,
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::RequestBody),
            ),
            (
                crate::StreamRequestRelayErrorKind::AtCapacity,
                PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Capacity),
            ),
            (
                crate::StreamRequestRelayErrorKind::SinkFailed,
                PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::HttpHandshake),
            ),
        ] {
            let health = StreamRequestHealth::default();
            health.record_relay_error(kind);
            assert_eq!(health.get(), Some(expected));
        }
    }

    #[tokio::test]
    async fn dropping_processed_origin_body_fails_queued_publication_leases() {
        let publication = RequestBodyPublication::default();
        let (_sender, body) = Channel::new(1);
        let origin_body = OriginRequestBody::Processed {
            body,
            publication: publication.clone(),
        };

        let (data_completion, data_delivered) = oneshot::channel();
        publication.register_data(RequestSegmentLease::new(RequestSegmentState::new(
            None,
            data_completion,
        )));
        let (terminal_completion, terminal_delivered) = oneshot::channel();
        publication.register_terminal(RequestSegmentLease::new(RequestSegmentState::new(
            None,
            terminal_completion,
        )));

        drop(origin_body);

        assert_eq!(
            data_delivered.await.unwrap(),
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(
            terminal_delivered.await.unwrap(),
            Err(RuntimeError::ServiceFailure)
        );
    }

    #[tokio::test]
    async fn closed_processed_origin_body_rejects_late_publication_lease() {
        let publication = RequestBodyPublication::default();
        let (_sender, body) = Channel::new(1);
        drop(OriginRequestBody::Processed {
            body,
            publication: publication.clone(),
        });

        let (completion, delivered) = oneshot::channel();
        publication.register_terminal(RequestSegmentLease::new(RequestSegmentState::new(
            None, completion,
        )));

        assert_eq!(delivered.await.unwrap(), Err(RuntimeError::ServiceFailure));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ordinary_forwarding_reports_exact_status_to_passive_health() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let named = http_access_types::NamedDirectConnectEndpoint::new(
            DirectEndpointId::new("status-aware").unwrap(),
            http_access_types::DirectConnectEndpoint::new(
                CanonicalHost::new(endpoint.ip().to_string()).unwrap(),
                std::num::NonZeroU16::new(endpoint.port()).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Http,
            None,
        );
        let route = Route::direct_endpoint(named.clone());
        let network = network();
        let identity = SnapshotIdentity::new();
        let clock = ManualClock::running();
        let definition =
            http_access_types::DirectEndpointDefinition::try_from(named.clone()).unwrap();
        let health = crate::endpoint_health::EndpointHealthRegistry::for_snapshot(
            clock.clone(),
            Arc::new(crate::endpoint_health::NoopEndpointHealthObserver),
            identity.clone(),
            [0; 16],
        );
        health
            .expect_endpoint(&definition, HttpProtocol::Http1)
            .unwrap();
        health
            .register_endpoint(
                named.clone(),
                HttpProtocol::Http1,
                Some(crate::endpoint_health::EndpointHealthPolicy {
                    active_monitoring: false,
                    initial_eligibility: crate::endpoint_health::InitialEligibility::Optimistic,
                    passive: Some(
                        crate::endpoint_health::PassiveEndpointHealthPolicy::new(1, 1, vec![503])
                            .unwrap(),
                    ),
                    active_failure_threshold: 1,
                    active_success_threshold: 1,
                    half_open_success_threshold: 1,
                    base_ejection_millis: 1_000,
                    max_ejection_millis: 1_000,
                }),
            )
            .unwrap();
        health.seal().unwrap();
        let server = tokio::spawn(async move {
            for response in [
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .as_slice(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_http_request_head(&mut stream).await;
                stream.write_all(response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        for (attempt, expected_status) in [503, 200].into_iter().enumerate() {
            if attempt == 1 {
                clock.set(1_000);
            }
            let fixture = exchange_with_options(
                endpoint,
                None,
                HttpVersion::Http11,
                None,
                clock.clone(),
                identity.clone(),
                None,
                HttpProtocol::Http1,
                route.clone(),
                TransportSecurity::Cleartext,
                StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
                Vec::new(),
                None,
                &network,
            )
            .await;
            let executor = ForwardingExecutor::activate(
                Arc::clone(&network),
                HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                TlsTrust::Insecure,
                AllowedForwardingRoutes::new(
                    fixture.snapshot.identity().clone(),
                    Route::direct_origin(),
                    AllowedForwardingRouteSet::new(vec![definition.clone()], Vec::new()),
                )
                .unwrap(),
                None,
                Some(health.verifier()),
                &fixture.snapshot,
                &ForwardingCancellation::new(),
            )
            .unwrap();
            let resources = resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(AtomicUsize::new(0)),
            );
            let response = executor
                .execute_with_health_permit(
                    fixture.exchange,
                    fixture.target,
                    resources,
                    health
                        .reserve_endpoint(named.id(), HttpProtocol::Http1)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.head().status(), expected_status);
            assert_eq!(
                health.snapshot()[0].state(),
                if attempt == 0 {
                    crate::endpoint_health::EndpointHealthState::Ejected
                } else {
                    crate::endpoint_health::EndpointHealthState::Healthy
                }
            );
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn active_http1_probe_sends_only_fixed_get_and_authority_and_uses_head_status() {
        let endpoint = http_access_types::NamedDirectConnectEndpoint::new(
            DirectEndpointId::new("model-a").unwrap(),
            DirectConnectEndpoint::new(
                CanonicalHost::new("192.0.2.9").unwrap(),
                std::num::NonZeroU16::new(8080).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Http,
            Some(
                DirectEndpointUpstreamAuthority::new(
                    CanonicalHost::new("model-a.internal.example").unwrap(),
                )
                .unwrap(),
            ),
        );
        let input =
            EndpointProbeInput::new(endpoint, HttpProtocol::Http1, "/healthz".into(), vec![204])
                .unwrap();
        let (client, mut server) = tokio::io::duplex(16 * 1_024);
        let captured = tokio::spawn(async move {
            let mut request = Vec::new();
            loop {
                let mut byte = [0_u8; 1];
                server.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            server
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            request
        });
        let cancellation = ForwardingCancellation::new();
        let clock = TestClock::running();
        let deadline = clock.monotonic_millis() + 1_000;
        assert_eq!(
            probe_response_head(
                Box::new(client),
                &input,
                None,
                &cancellation,
                clock,
                deadline,
            )
            .await,
            Ok(204)
        );
        let request = captured.await.unwrap();
        assert_eq!(
            request,
            b"GET /healthz HTTP/1.1\r\nhost: model-a.internal.example\r\n\r\n"
        );
        assert!(!request.windows(13).any(|window| window == b"authorization"));
        assert!(!request.windows(6).any(|window| window == b"cookie"));
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn active_https_h2_probe_uses_exact_authority_sni_alpn_and_no_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_endpoint = listener.local_addr().unwrap();
        let named = http_access_types::NamedDirectConnectEndpoint::new(
            DirectEndpointId::new("probe-model").unwrap(),
            DirectConnectEndpoint::new(
                CanonicalHost::new("physical.example").unwrap(),
                std::num::NonZeroU16::new(443).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Https,
            Some(
                DirectEndpointUpstreamAuthority::new(CanonicalHost::new("parent.example").unwrap())
                    .unwrap(),
            ),
        );
        let facts = ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap();
        let network = Arc::new(
            ForwardingDevHarness::new(facts)
                .map_direct_endpoint(named.endpoint(), local_endpoint)
                .unwrap()
                .into_standalone_guard(),
        );
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![crate::tls_trust::test_insecure_registration(generation)],
            resource_limits: RuntimeResourceLimits::new(1024 * 1024, 1024 * 1024, 0).unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let allowed = AllowedForwardingRoutes::new(
            identity,
            Route::direct_origin(),
            AllowedForwardingRouteSet::new(
                vec![http_access_types::DirectEndpointDefinition::try_from(named.clone()).unwrap()],
                Vec::new(),
            ),
        )
        .unwrap();
        let executor = ForwardingExecutor::activate(
            Arc::clone(&network),
            HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
            TlsTrust::Insecure,
            allowed,
            None,
            None,
            &snapshot,
            &ForwardingCancellation::new(),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = accept_test_tls(stream, HttpProtocol::Http2).await;
            let sni = tls.get_ref().1.server_name().map(str::to_owned);
            let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            let request = serve_selected_protocol(tls, HttpProtocol::Http2).await;
            (sni, alpn, request)
        });
        let input =
            EndpointProbeInput::new(named, HttpProtocol::Http2, "/healthz".into(), vec![200])
                .unwrap();
        let clock = TestClock::running();
        let outcome = executor
            .probe_endpoint(
                &input,
                None,
                None,
                &ForwardingCancellation::new(),
                clock.clone(),
                clock.monotonic_millis() + 2_000,
            )
            .await;
        assert_eq!(outcome, EndpointProbeOutcome::Healthy { status: 200 });
        let (sni, alpn, request) = server.await.unwrap();
        assert_eq!(sni.as_deref(), Some("parent.example"));
        assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(request.version, Version::HTTP_2);
        assert_eq!(request.uri, "https://parent.example/healthz");
        for prohibited in ["authorization", "cookie", "proxy-authorization"] {
            assert!(!request.headers.contains_key(prohibited));
        }
    }
    use http_body_util::BodyExt as _;
    use hyper::body::Incoming;
    use hyper_util::rt::TokioExecutor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket};
    #[cfg(feature = "dev-harness")]
    use tokio_rustls::TlsAcceptor;

    use super::*;
    #[cfg(feature = "dev-harness")]
    use crate::ForwardingDevHarness;
    use crate::test_body::{TestBody, TestBodySender};
    use crate::{
        BodyBounds, BodyBudget, BodySource, BodySourceEvent, BoxFuture, ForwardingAdmission,
        ForwardingDeliveryCompletion, ForwardingNetworkFacts, ForwardingObservation,
        ForwardingRetention, ForwardingSourceCompletion, ForwardingTerminal,
        ForwardingTerminalOutcome, ForwardingTerminalOwner, InterceptedRequestFacts,
        MAX_HEADER_HYGIENE_BYTES, MAX_HEADER_HYGIENE_FIELDS, ObservationDelivery,
        ObservationRecord, RuntimeBody, RuntimeRequest, RuntimeResourceLimits, RuntimeTrailers,
        SnapshotLeaseInput, SnapshotRegistries, StandaloneTrusted, prepare_standalone_exchange,
    };

    #[test]
    fn body_storage_denials_preserve_scope_through_forwarding_mapping() {
        for denial in [
            BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            BodyStorageChargeError::GlobalCapacityExceeded,
            BodyStorageChargeError::RequestCapacityExceeded,
            BodyStorageChargeError::Unavailable,
        ] {
            assert_eq!(
                map_runtime_error(RuntimeError::BodyStorageCharge(denial)),
                ForwardingError::BodyStorageCharge(denial)
            );
        }
        assert_eq!(
            local_failure_response(ForwardingError::BodyStorageCharge(
                BodyStorageChargeError::QuotaSubjectCapacityExceeded
            ))
            .status(),
            429
        );
        assert_eq!(
            local_failure_response(ForwardingError::BodyStorageCharge(
                BodyStorageChargeError::GlobalCapacityExceeded
            ))
            .status(),
            503
        );
        assert_eq!(
            local_failure_response(ForwardingError::BodyStorageCharge(
                BodyStorageChargeError::RequestCapacityExceeded
            ))
            .status(),
            503
        );
        let unavailable = BodyStorageChargeError::Unavailable;
        let body_errors = RequestBodyErrorState::default();
        body_errors.record(RuntimeError::BodyStorageCharge(unavailable));
        assert_eq!(
            map_request_body_failure(
                &ForwardingCancellation::new(),
                &body_errors,
                ForwardingError::Http
            ),
            ForwardingError::BodyStorageCharge(unavailable)
        );
        assert_eq!(
            local_failure_response(ForwardingError::BodyStorageCharge(unavailable)).status(),
            503
        );
        assert_eq!(
            local_failure_response(ForwardingError::RequestBodyTooLarge).status(),
            413
        );
        assert_eq!(
            local_failure_response(ForwardingError::PolicyDenied).status(),
            403
        );
    }

    struct TestClock {
        started: Instant,
        immediate_deadline: Arc<AtomicBool>,
        deadline_wakeup: Arc<tokio::sync::Notify>,
    }

    impl TestClock {
        fn running() -> Arc<Self> {
            Arc::new(Self {
                started: Instant::now(),
                immediate_deadline: Arc::new(AtomicBool::new(false)),
                deadline_wakeup: Arc::new(tokio::sync::Notify::new()),
            })
        }

        fn expire_sleeps(&self) {
            self.immediate_deadline.store(true, Ordering::SeqCst);
            self.deadline_wakeup.notify_waiters();
        }
    }

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
        }

        fn unix_millis(&self) -> u64 {
            0
        }

        fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
            if self.immediate_deadline.load(Ordering::SeqCst) {
                return Box::pin(std::future::ready(()));
            }
            let delay = deadline_millis.saturating_sub(self.monotonic_millis());
            let immediate_deadline = Arc::clone(&self.immediate_deadline);
            let deadline_wakeup = Arc::clone(&self.deadline_wakeup);
            Box::pin(async move {
                if immediate_deadline.load(Ordering::SeqCst) {
                    return;
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(delay)) => {},
                    () = deadline_wakeup.notified() => {},
                }
            })
        }
    }

    struct ManualClock(AtomicU64);

    impl ManualClock {
        fn running() -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(0)))
        }

        fn set(&self, millis: u64) {
            self.0.store(millis, Ordering::SeqCst);
        }
    }

    impl Clock for ManualClock {
        fn monotonic_millis(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            0
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    #[cfg(feature = "dev-harness")]
    const TEST_TLS_CERT_DER: &str = "MIIBsTCCAVigAwIBAgIUcJM6kRM5t5n+IGgXpUXAhhmP5I4wCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOb3JpZ2luLmV4YW1wbGUwHhcNMjYwNzE2MjM0MzE5WhcNMzYwNzEzMjM0MzE5WjAZMRcwFQYDVQQDDA5vcmlnaW4uZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIF5bOePDu9WqIxGzlNrslytodlBJHJd7kcvyL+ycpF7t8qRMho+glxaOChT/c3ITIfsmTuMOQah0ran4x3DWzmjfjB8MB0GA1UdDgQWBBTV7Dpw3/mu4++PPRdHjIr9/JcLyTAfBgNVHSMEGDAWgBTV7Dpw3/mu4++PPRdHjIr9/JcLyTAPBgNVHRMBAf8EBTADAQH/MCkGA1UdEQQiMCCCDm9yaWdpbi5leGFtcGxlgg5wYXJlbnQuZXhhbXBsZTAKBggqhkjOPQQDAgNHADBEAiBMvKjzDi9HwC9+kFRoGR1LUUXUmzJV6TBdCm+prWPddAIgJSkreSe8HW27013Dx1MjxNFaqVQP+ppm22B332fV2wU=";
    #[cfg(feature = "dev-harness")]
    const TEST_TLS_KEY_DER: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1LCk6cAzqUfNoh6ivcNzXeC3Z2hV5nxfjE4v347zHwKhRANCAASBeWznjw7vVqiMRs5Ta7JcraHZQSRyXe5HL8i/snKRe7fKkTIaPoJcWjgoU/3NyEyH7Jk7jDkGodK2p+Mdw1s5";

    #[cfg(feature = "dev-harness")]
    async fn accept_test_tls<S>(
        stream: S,
        protocol: HttpProtocol,
    ) -> tokio_rustls::server::TlsStream<S>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let certificate = rustls::pki_types::CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(TEST_TLS_CERT_DER)
                .unwrap(),
        );
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(TEST_TLS_KEY_DER)
                .unwrap(),
        );
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        config.alpn_protocols = vec![match protocol {
            HttpProtocol::Http1 => b"http/1.1".to_vec(),
            HttpProtocol::Http2 => b"h2".to_vec(),
        }];
        TlsAcceptor::from(Arc::new(config))
            .accept(stream)
            .await
            .unwrap()
    }

    struct DropProbe(Arc<AtomicUsize>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingDownstreamAbort(Arc<AtomicUsize>);

    impl crate::ForwardingDownstreamAbort for RecordingDownstreamAbort {
        fn abort(self: Box<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingTerminal {
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    }

    struct CompletionObservation {
        completions: Arc<AtomicUsize>,
    }

    struct LocalResponseObservation {
        responses: Arc<Mutex<Vec<ForwardingLocalResponse>>>,
        response_heads: Option<Arc<AtomicUsize>>,
    }

    struct HeadPreparationObservation {
        failures: Arc<AtomicUsize>,
        heads: Arc<AtomicUsize>,
        fail_observation: bool,
    }

    impl ForwardingObservation for HeadPreparationObservation {
        fn request_head_preparation_failed(&mut self) -> ObservationDelivery {
            self.failures.fetch_add(1, Ordering::SeqCst);
            if self.fail_observation {
                ObservationDelivery::Dropped
            } else {
                ObservationDelivery::Accepted
            }
        }

        fn request_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingRequestHead,
        ) -> ObservationDelivery {
            self.heads.fetch_add(1, Ordering::SeqCst);
            ObservationDelivery::Accepted
        }

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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

        fn local_response(&mut self, _response: &ForwardingLocalResponse) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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

    impl ForwardingObservation for CompletionObservation {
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

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_trailers(
            &mut self,
            _record: ObservationRecord,
            _field_count: usize,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_source_complete(&mut self, _completion: ForwardingSourceCompletion) {
            self.completions.fetch_add(1, Ordering::SeqCst);
        }

        fn local_response(&mut self, _response: &ForwardingLocalResponse) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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

    impl ForwardingObservation for LocalResponseObservation {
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

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(*response);
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            if let Some(response_heads) = &self.response_heads {
                response_heads.fetch_add(1, Ordering::SeqCst);
            }
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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

    struct PendingTerminal {
        finishes: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
    }

    struct ErrorTerminal {
        finishes: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
    }

    impl ForwardingTerminal for PendingTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl ForwardingTerminal for ErrorTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Err(RuntimeError::ServiceFailure)))
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl ForwardingTerminal for RecordingTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(outcome);
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ExchangeFixture {
        exchange: crate::StandaloneExchange,
        target: ResolvedForwardingTarget,
        snapshot: SnapshotLease,
        origin_protocol: HttpProtocol,
        cancellation: ForwardingCancellation,
    }

    fn origin(endpoint: SocketAddr) -> CanonicalUrl {
        let scheme = HttpScheme::Http;
        CanonicalUrl::new(
            scheme,
            CanonicalAuthority::new(
                scheme,
                CanonicalHost::new(endpoint.ip().to_string()).unwrap(),
                endpoint.port(),
            )
            .unwrap(),
            "/resource",
            None,
        )
        .unwrap()
    }

    #[cfg(feature = "dev-harness")]
    #[derive(Clone, Copy, Debug)]
    enum TestTopology {
        DirectClear,
        DirectTls,
        EndpointHttpToHttp,
        EndpointHttpToHttps,
        EndpointHttpsToHttp,
        EndpointHttpsToHttps,
        HttpParentClear,
        HttpsParentClear,
        HttpParentTls,
        HttpsParentTls,
    }

    #[cfg(feature = "dev-harness")]
    fn semantic_url(scheme: HttpScheme, host: &str, port: u16, path: &str) -> CanonicalUrl {
        CanonicalUrl::new(
            scheme,
            CanonicalAuthority::new(scheme, CanonicalHost::new(host.to_owned()).unwrap(), port)
                .unwrap(),
            path,
            Some("q=1".to_owned()),
        )
        .unwrap()
    }

    async fn exchange(
        endpoint: SocketAddr,
        clock: Arc<dyn Clock>,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        exchange_with_protocol(
            endpoint,
            clock,
            identity,
            credential,
            HttpProtocol::Http1,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            network,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn exchange_with_options(
        endpoint: SocketAddr,
        origin_override: Option<CanonicalUrl>,
        ingress_version: HttpVersion,
        framing_override: Option<BodyFraming>,
        clock: Arc<dyn Clock>,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        origin_protocol: HttpProtocol,
        route: Route,
        origin_security: TransportSecurity,
        timeouts: StageTimeouts,
        headers: Vec<HeaderField>,
        body_override: Option<RuntimeBody>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        exchange_with_options_and_trailer_policy(
            endpoint,
            origin_override,
            ingress_version,
            framing_override,
            clock,
            identity,
            credential,
            origin_protocol,
            route,
            origin_security,
            timeouts,
            headers,
            Vec::new(),
            body_override,
            TrailerPolicy::Deny,
            None,
            network,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn exchange_with_options_and_trailer_policy(
        endpoint: SocketAddr,
        origin_override: Option<CanonicalUrl>,
        ingress_version: HttpVersion,
        framing_override: Option<BodyFraming>,
        clock: Arc<dyn Clock>,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        origin_protocol: HttpProtocol,
        route: Route,
        origin_security: TransportSecurity,
        timeouts: StageTimeouts,
        headers: Vec<HeaderField>,
        request_mutation_batches: Vec<HeaderMutationBatch>,
        body_override: Option<RuntimeBody>,
        trailer_policy: TrailerPolicy,
        response_limits: Option<BodyLimits>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        let origin = origin_override.unwrap_or_else(|| origin(endpoint));
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            ingress_version,
            HttpMethod::new("GET").unwrap(),
            origin.clone(),
            headers,
            BodyMetadata::new(framing_override.unwrap_or_else(|| {
                if ingress_version == HttpVersion::Http2 {
                    BodyFraming::Http2Stream
                } else {
                    BodyFraming::None
                }
            })),
            None,
        )
        .unwrap();
        let body = body_override.unwrap_or_else(|| {
            RuntimeBody::from_chunks(
                Vec::new(),
                BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
                clock,
                crate::test_body_budget(4096).unwrap(),
                10_000,
            )
            .unwrap()
        });
        let request = RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
            PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
            BodyRepresentation::PreservedContentCoded,
            body,
            10_000,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        exchange_for_request(
            request,
            identity,
            credential,
            origin_protocol,
            route,
            origin_security,
            timeouts,
            request_mutation_batches,
            trailer_policy,
            response_limits,
            network,
        )
        .await
    }

    /// Plans and prepares a standalone exchange around an already built
    /// request; the plan's body representation follows the request's.
    #[allow(clippy::too_many_arguments)]
    async fn exchange_for_request(
        request: RuntimeRequest,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        origin_protocol: HttpProtocol,
        route: Route,
        origin_security: TransportSecurity,
        timeouts: StageTimeouts,
        request_mutation_batches: Vec<HeaderMutationBatch>,
        trailer_policy: TrailerPolicy,
        response_limits: Option<BodyLimits>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        exchange_for_request_with_limits(
            request,
            identity,
            credential,
            origin_protocol,
            route,
            origin_security,
            timeouts,
            request_mutation_batches,
            trailer_policy,
            BodyLimits::new(1024, 1024, 1, 1, 1024, 4, 256).unwrap(),
            response_limits,
            network,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_for_request_with_limits(
        request: RuntimeRequest,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        origin_protocol: HttpProtocol,
        route: Route,
        origin_security: TransportSecurity,
        timeouts: StageTimeouts,
        request_mutation_batches: Vec<HeaderMutationBatch>,
        trailer_policy: TrailerPolicy,
        limits: BodyLimits,
        response_limits: Option<BodyLimits>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        let (exchange, prepared, snapshot) = prepare_exchange_for_request(
            request,
            identity,
            credential,
            origin_protocol,
            route,
            origin_security,
            UpgradePolicy::Deny,
            timeouts,
            request_mutation_batches,
            trailer_policy,
            limits,
            response_limits,
            network,
        );
        let cancellation = ForwardingCancellation::new();
        let target = network.resolve(prepared, &cancellation).await.unwrap();
        ExchangeFixture {
            exchange,
            target,
            snapshot,
            origin_protocol,
            cancellation,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_exchange_for_request(
        request: RuntimeRequest,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        origin_protocol: HttpProtocol,
        route: Route,
        origin_security: TransportSecurity,
        upgrade: UpgradePolicy,
        timeouts: StageTimeouts,
        request_mutation_batches: Vec<HeaderMutationBatch>,
        trailer_policy: TrailerPolicy,
        limits: BodyLimits,
        response_limits: Option<BodyLimits>,
        network: &ForwardingNetworkGuard,
    ) -> (
        crate::StandaloneExchange,
        crate::PreparedForwardingTarget,
        SnapshotLease,
    ) {
        let origin = request.facts().url().clone();
        let ingress_version = request.facts().version();
        let lineage = request.begin_provider_invocation();
        let generation = PolicyGeneration::new(1).unwrap();
        let credential_mutations = credential
            .map(|reference| {
                vec![CredentialMutation::bearer(
                    reference.clone(),
                    http_access_types::CredentialTransportRequirement::CleartextAllowed,
                )]
            })
            .unwrap_or_default();
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding: request.binding().unwrap(),
            origin: origin.clone(),
            origin_protocol,
            route,
            origin_security,
            managed_network_policy: None,
            timeouts,
            request_body: RequestBodyPolicy::new(
                request.body_representation(),
                limits,
                trailer_policy,
            )
            .unwrap(),
            response: ResponsePolicy::new(
                response_limits.unwrap_or(limits),
                1_000,
                RedirectPolicy::ReturnToCaller,
            )
            .unwrap(),
            request_mutation_batches,
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade,
            provenance: DecisionProvenance::new(
                generation,
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 1),
                None,
            ),
            credential_mutations,
        })
        .unwrap();
        let registries = credential.map_or_else(
            || SnapshotRegistries::empty(&identity),
            |reference| {
                SnapshotRegistries::new(&identity, std::slice::from_ref(reference), &[], &[])
                    .unwrap()
            },
        );
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers: Vec::new(),
            registries,
            managed_network_policies: Vec::new(),
            tls_trust: vec![crate::tls_trust::test_insecure_registration(generation)],
            resource_limits: RuntimeResourceLimits::new(1024 * 1024, 1024 * 1024, 0).unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let ingress_protocol = match ingress_version {
            HttpVersion::Http2 => HttpProtocol::Http2,
            HttpVersion::Http10 | HttpVersion::Http11 => HttpProtocol::Http1,
        };
        let prepared = network
            .preflight(&origin, ingress_protocol, origin_protocol, plan.route())
            .unwrap()
            .bind_for_request(&request, origin_protocol, plan.route(), network)
            .unwrap();
        let standalone = StandaloneTrusted::validate(plan, &request, &snapshot).unwrap();
        let exchange = prepare_standalone_exchange(lineage, standalone, request).unwrap();
        (exchange, prepared, snapshot)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_with_protocol(
        endpoint: SocketAddr,
        clock: Arc<dyn Clock>,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        origin_protocol: HttpProtocol,
        timeouts: StageTimeouts,
        headers: Vec<HeaderField>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        exchange_with_options(
            endpoint,
            None,
            HttpVersion::Http11,
            None,
            clock,
            identity,
            credential,
            origin_protocol,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            timeouts,
            headers,
            None,
            network,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn upgrade_exchange_with_credentials(
        endpoint: SocketAddr,
        identity: SnapshotIdentity,
        credential: Option<&CredentialRef>,
        credential_header: Option<&AccessHeaderName>,
        websocket: bool,
        headers: Vec<HeaderField>,
        _clock: Arc<dyn Clock>,
        framing: BodyFraming,
        body: RuntimeBody,
        response_mutation_batches: Vec<HeaderMutationBatch>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        let origin = origin(endpoint);
        let protocol = UpgradeProtocol::new("test-echo").unwrap();
        let upgrade_intent = if websocket {
            UpgradeIntent::WebSocket
        } else {
            UpgradeIntent::Other(protocol.clone())
        };
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            HttpMethod::new("POST").unwrap(),
            origin.clone(),
            headers,
            BodyMetadata::new(framing),
            Some(upgrade_intent),
        )
        .unwrap();
        let request = RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
            PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
            BodyRepresentation::PreservedContentCoded,
            body,
            10_000,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let lineage = request.begin_provider_invocation();
        let generation = PolicyGeneration::new(1).unwrap();
        let limits = BodyLimits::new(128 * 1024, 128 * 1024, 1, 1, 128 * 1024, 4, 256).unwrap();
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding: request.binding().unwrap(),
            origin: origin.clone(),
            origin_protocol: HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Cleartext,
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 1_000, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches,
            redaction: None,
            capture: None,
            upgrade: if websocket {
                UpgradePolicy::WebSocket
            } else {
                UpgradePolicy::Opaque(protocol)
            },
            provenance: DecisionProvenance::new(
                generation,
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 1),
                None,
            ),
            credential_mutations: credential
                .map(|reference| {
                    vec![credential_header.map_or_else(
                        || {
                            CredentialMutation::bearer(
                                reference.clone(),
                                http_access_types::CredentialTransportRequirement::CleartextAllowed,
                            )
                        },
                        |name| {
                            CredentialMutation::custom_header(
                                name.clone(),
                                reference.clone(),
                                http_access_types::CredentialTransportRequirement::CleartextAllowed,
                            )
                            .expect("test custom credential destination is valid")
                        },
                    )]
                })
                .unwrap_or_default(),
        })
        .unwrap();
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers: Vec::new(),
            registries: credential.map_or_else(
                || SnapshotRegistries::empty(plan.snapshot_identity()),
                |reference| {
                    SnapshotRegistries::new(
                        plan.snapshot_identity(),
                        std::slice::from_ref(reference),
                        &[],
                        &[],
                    )
                    .unwrap()
                },
            ),
            managed_network_policies: Vec::new(),
            tls_trust: vec![crate::tls_trust::test_insecure_registration(generation)],
            resource_limits: RuntimeResourceLimits::new(1024 * 1024, 1024 * 1024, 0).unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let prepared = network
            .preflight(
                &origin,
                HttpProtocol::Http1,
                HttpProtocol::Http1,
                &Route::direct_origin(),
            )
            .unwrap()
            .bind_for_request(
                &request,
                HttpProtocol::Http1,
                &Route::direct_origin(),
                network,
            )
            .unwrap();
        let cancellation = ForwardingCancellation::new();
        let target = network.resolve(prepared, &cancellation).await.unwrap();
        let standalone = StandaloneTrusted::validate(plan, &request, &snapshot).unwrap();
        let exchange = prepare_standalone_exchange(lineage, standalone, request).unwrap();
        ExchangeFixture {
            exchange,
            target,
            snapshot,
            origin_protocol: HttpProtocol::Http1,
            cancellation,
        }
    }

    async fn upgrade_exchange(
        endpoint: SocketAddr,
        clock: Arc<dyn Clock>,
        framing: BodyFraming,
        body: RuntimeBody,
        response_mutation_batches: Vec<HeaderMutationBatch>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        upgrade_exchange_with_credentials(
            endpoint,
            SnapshotIdentity::new(),
            None,
            None,
            false,
            Vec::new(),
            clock,
            framing,
            body,
            response_mutation_batches,
            network,
        )
        .await
    }

    fn runtime_body(
        chunks: Vec<Vec<u8>>,
        clock: Arc<dyn Clock>,
        budget: BodyBudget,
    ) -> RuntimeBody {
        RuntimeBody::from_chunks(
            chunks,
            BodyBounds::new(128 * 1024, 128 * 1024, 128 * 1024, 0, 0, 1_000).unwrap(),
            clock,
            budget,
            10_000,
        )
        .unwrap()
    }

    fn repeated_headers(count: usize) -> Vec<HeaderField> {
        (0..count)
            .map(|_| {
                HeaderField::new(
                    http_access_types::HeaderName::new("x-fill".to_owned()).unwrap(),
                    http_access_types::HeaderValue::new(b"x".to_vec()).unwrap(),
                )
            })
            .collect()
    }

    fn one_sized_header(value_bytes: usize) -> Vec<HeaderField> {
        vec![HeaderField::new(
            http_access_types::HeaderName::new("x-pad".to_owned()).unwrap(),
            http_access_types::HeaderValue::new(vec![b'x'; value_bytes]).unwrap(),
        )]
    }

    async fn credential_exchange(
        endpoint: SocketAddr,
        protocol: HttpProtocol,
        headers: Vec<HeaderField>,
        network: &ForwardingNetworkGuard,
    ) -> (ExchangeFixture, CredentialRef) {
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1)
                .unwrap();
        let fixture = exchange_with_protocol(
            endpoint,
            TestClock::running(),
            identity,
            Some(&reference),
            protocol,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            headers,
            network,
        )
        .await;
        (fixture, reference)
    }

    async fn upgrade_credential_exchange(
        endpoint: SocketAddr,
        headers: Vec<HeaderField>,
        network: &ForwardingNetworkGuard,
    ) -> (ExchangeFixture, CredentialRef) {
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1)
                .unwrap();
        let clock = TestClock::running();
        let fixture = upgrade_exchange_with_credentials(
            endpoint,
            identity,
            Some(&reference),
            None,
            false,
            headers,
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            network,
        )
        .await;
        (fixture, reference)
    }

    fn network() -> Arc<ForwardingNetworkGuard> {
        Arc::new(ForwardingNetworkGuard::system(
            ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap(),
        ))
    }

    fn executor(
        network: Arc<ForwardingNetworkGuard>,
        fixture: &ExchangeFixture,
    ) -> ForwardingExecutor {
        ForwardingExecutor::activate(
            network,
            HttpProtocolSet::new(vec![fixture.origin_protocol]).unwrap(),
            TlsTrust::Insecure,
            allowed_routes(&fixture.snapshot, Route::direct_origin()),
            None,
            None,
            &fixture.snapshot,
            &ForwardingCancellation::new(),
        )
        .unwrap()
    }

    fn allowed_routes(snapshot: &SnapshotLease, route: Route) -> AllowedForwardingRoutes {
        AllowedForwardingRoutes::new(
            snapshot.identity().clone(),
            route,
            AllowedForwardingRouteSet::new(Vec::new(), Vec::new()),
        )
        .unwrap()
    }

    #[test]
    fn acl_parent_presentation_is_dedicated_and_secret_safe() {
        let presentation = AclProxyParentPresentation::new(
            SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap(),
        );
        assert_eq!(presentation.retained_secret_bytes(), 32);
        let mut headers = HeaderMap::new();
        presentation.publish(&mut headers).unwrap();
        assert_eq!(
            headers[HTTP_IDENTITY_TOKEN_HEADER].as_bytes(),
            b"abcdefghijklmnopqrstuvwxyzABCDEF"
        );
        assert!(headers[HTTP_IDENTITY_TOKEN_HEADER].is_sensitive());
        assert!(!format!("{headers:?}").contains("abcdefghijklmnopqrstuvwxyzABCDEF"));
        assert_eq!(
            presentation.publish(&mut headers),
            Err(ForwardingError::Header)
        );

        let mut maximum = HeaderMap::with_capacity(MAX_HEADER_HYGIENE_FIELDS);
        for _ in 0..MAX_HEADER_HYGIENE_FIELDS {
            maximum.append("x-fill", HeaderValue::from_static("x"));
        }
        assert_eq!(
            presentation.publish(&mut maximum),
            Err(ForwardingError::Limit)
        );
        assert!(!maximum.contains_key(HTTP_IDENTITY_TOKEN_HEADER));
    }

    #[tokio::test]
    async fn acl_parent_presentation_is_rejected_for_direct_activation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            ManualClock::running(),
            SnapshotIdentity::new(),
            None,
            &network,
        )
        .await;
        let result = ForwardingExecutor::activate(
            network,
            HttpProtocolSet::new(vec![fixture.origin_protocol]).unwrap(),
            TlsTrust::Insecure,
            allowed_routes(&fixture.snapshot, Route::direct_origin()),
            Some(ParentProxyAuthentication::AclProxy(
                AclProxyParentPresentation::new(
                    SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap(),
                ),
            )),
            None,
            &fixture.snapshot,
            &ForwardingCancellation::new(),
        );
        assert!(matches!(
            result,
            Err(ForwardingActivationError::InvalidPresentation)
        ));
    }

    #[tokio::test]
    async fn mixed_activation_accepts_presentation_only_for_global_acl_parent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            ManualClock::running(),
            SnapshotIdentity::new(),
            None,
            &network,
        )
        .await;
        let parent = http_access_url::canonicalize_http_url("http://parent.example:8080/").unwrap();
        let endpoint = http_access_types::DirectConnectEndpoint::new(
            http_access_types::CanonicalHost::new("physical.example").unwrap(),
            std::num::NonZeroU16::new(8443).unwrap(),
        )
        .unwrap();
        let endpoint = http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("physical").unwrap(),
            endpoint,
            http_access_types::DirectEndpointTransport::Http,
            None,
        );
        let routes = AllowedForwardingRoutes::new(
            fixture.snapshot.identity().clone(),
            Route::AclProxyParent {
                target: parent,
                security: TransportSecurity::Cleartext,
            },
            AllowedForwardingRouteSet::new(
                vec![http_access_types::DirectEndpointDefinition::try_from(endpoint).unwrap()],
                Vec::new(),
            ),
        )
        .unwrap();

        let executor = ForwardingExecutor::activate(
            network,
            HttpProtocolSet::new(vec![fixture.origin_protocol]).unwrap(),
            TlsTrust::Insecure,
            routes,
            Some(ParentProxyAuthentication::AclProxy(
                AclProxyParentPresentation::new(
                    SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap(),
                ),
            )),
            None,
            &fixture.snapshot,
            &ForwardingCancellation::new(),
        )
        .unwrap();
        assert!(matches!(
            executor.allowed_routes.global_route(),
            Route::AclProxyParent { .. }
        ));
        assert_eq!(executor.allowed_routes.endpoint_count(), 1);
    }

    #[tokio::test]
    async fn linked_identity_lifetime_blocks_pre_yield_connect_and_cancels_in_flight_exchange() {
        for cancel_before_execution in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = network();
            let fixture = exchange(
                listener.local_addr().unwrap(),
                TestClock::running(),
                SnapshotIdentity::new(),
                None,
                &network,
            )
            .await;
            let executor = executor(Arc::clone(&network), &fixture);
            let retirement = ForwardingCancellation::new();
            if cancel_before_execution {
                retirement.cancel();
            }
            let resources = resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(AtomicUsize::new(0)),
            );
            resources
                .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
                    Arc::new(retirement.clone()),
                ))
                .unwrap();
            let execution = tokio::spawn(async move {
                executor
                    .execute(fixture.exchange, fixture.target, resources)
                    .await
            });

            if cancel_before_execution {
                assert!(matches!(
                    execution.await.unwrap(),
                    Err(ForwardingError::Cancelled)
                ));
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), listener.accept())
                        .await
                        .is_err(),
                    "already-retired identity reached network connect"
                );
            } else {
                let (mut connected, _) =
                    tokio::time::timeout(Duration::from_secs(1), listener.accept())
                        .await
                        .expect("live identity reaches network connect")
                        .unwrap();
                retirement.cancel();
                assert!(matches!(
                    tokio::time::timeout(Duration::from_secs(1), execution)
                        .await
                        .expect("in-flight identity cancellation terminates execution")
                        .unwrap(),
                    Err(ForwardingError::Cancelled)
                ));
                let mut trailing = Vec::new();
                tokio::time::timeout(Duration::from_secs(1), connected.read_to_end(&mut trailing))
                    .await
                    .expect("cancelled exchange closes the connected transport")
                    .unwrap();
            }
        }
    }

    fn resources(
        plan: &ForwardingPlan,
        cancellation: ForwardingCancellation,
        drops: Arc<AtomicUsize>,
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    ) -> ForwardingResources {
        ForwardingResources::new(
            ForwardingAdmission::new(
                plan,
                Arc::new(crate::TestBodyStorageAccounting),
                DropProbe(Arc::clone(&drops)),
            ),
            ForwardingRetention::new(plan, DropProbe(drops)),
            cancellation,
            ForwardingTerminalOwner::new(RecordingTerminal { outcomes, abandons }),
        )
    }

    async fn upgrade_resources(
        plan: &ForwardingPlan,
        cancellation: ForwardingCancellation,
        drops: Arc<AtomicUsize>,
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    ) -> ForwardingResources {
        let handshake = upgrade_handshake(plan).await;
        resources(plan, cancellation, drops, outcomes, abandons).with_upgrade_handshake(handshake)
    }

    async fn upgrade_handshake(plan: &ForwardingPlan) -> crate::upgrade_runtime::UpgradeHandshake {
        let runtime = crate::UpgradeRuntime::try_new(crate::UpgradeRuntimeLimits::new(
            1,
            4 * 1024 * 1024,
            64 * 1024,
            Duration::from_secs(60),
        ))
        .unwrap();
        let (send, receive) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(
                crate::UpgradeAdmissionPlan::from_checked_parts(
                    plan.binding(),
                    plan.upgrade().clone(),
                    None,
                    Duration::from_millis(plan.timeouts().upgrade_idle_ms()),
                )
                .unwrap(),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let _ = send.send(handshake);
                },
            )
            .unwrap();
        receive.await.unwrap()
    }

    async fn upgrade_handshake_with_profile(
        plan: &ForwardingPlan,
        profile: RedactionProfile,
    ) -> crate::upgrade_runtime::UpgradeHandshake {
        let runtime = crate::UpgradeRuntime::try_new(crate::UpgradeRuntimeLimits::new(
            1,
            4 * 1024 * 1024,
            64 * 1024,
            Duration::from_secs(60),
        ))
        .unwrap();
        let admission = crate::UpgradeAdmissionPlan::from_checked_parts(
            plan.binding(),
            plan.upgrade().clone(),
            Some(profile),
            Duration::from_secs(30),
        )
        .unwrap();
        let (send, receive) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission,
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let _ = send.send(handshake);
                },
            )
            .unwrap();
        receive.await.unwrap()
    }

    fn wire_redaction_profile() -> RedactionProfile {
        let identity = SnapshotIdentity::new();
        let id = StableId::new("wire").unwrap();
        let reference = RedactionRef::new(identity.clone(), id.clone(), 1).unwrap();
        let prepared = PreparedRedactionSnapshot::prepare(
            RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
                id,
                http_access_redaction::ProfileRepresentation::Text,
                b"[MASKED]".to_vec(),
                RedactionLimits::new(4_096, 4_096, 1_024, 4_096, true, 1, 1, 1).unwrap(),
                vec![RedactionRuleSpec::new(
                    vec![b"secret".to_vec()],
                    Vec::new(),
                    Vec::new(),
                    RulePayloads::Both,
                )],
            )]),
            || false,
        )
        .unwrap();
        RedactionSnapshot::activate(identity, 1, prepared, Vec::new(), || false)
            .unwrap()
            .profile(&reference)
            .unwrap()
    }

    fn append_response_mutation(name: &str, values: &[&[u8]]) -> HeaderMutationBatch {
        HeaderMutationBatch::new(vec![
            HeaderMutation::append(
                HeaderMutationCondition::Always,
                http_access_types::HeaderName::new(name.to_owned()).unwrap(),
                values
                    .iter()
                    .map(|value| http_access_types::HeaderValue::new(value.to_vec()).unwrap())
                    .collect(),
            )
            .unwrap(),
        ])
        .unwrap()
    }

    #[tokio::test]
    async fn request_sanitation_failure_is_observed_before_any_request_head() {
        let network = network();
        let fixture = exchange_with_protocol(
            "127.0.0.1:9".parse().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            vec![HeaderField::new(
                http_access_types::HeaderName::new("connection".to_owned()).unwrap(),
                http_access_types::HeaderValue::new(b"not a token".to_vec()).unwrap(),
            )],
            &network,
        )
        .await;
        let failures = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(AtomicUsize::new(0));
        let observation = SharedForwardingObservation::new(Box::new(HeadPreparationObservation {
            failures: Arc::clone(&failures),
            heads: Arc::clone(&heads),
            fail_observation: false,
        }));

        assert!(matches!(
            build_request_head(
                &fixture.exchange,
                &fixture.exchange.plan_arc(),
                Some(&observation),
                None,
                None,
            ),
            Err(ForwardingError::Header)
        ));
        assert_eq!(failures.load(Ordering::SeqCst), 1);
        assert_eq!(heads.load(Ordering::SeqCst), 0);

        let failures = Arc::new(AtomicUsize::new(0));
        let observation = SharedForwardingObservation::new(Box::new(HeadPreparationObservation {
            failures: Arc::clone(&failures),
            heads: Arc::new(AtomicUsize::new(0)),
            fail_observation: true,
        }));
        for _ in 0..2 {
            assert!(matches!(
                build_request_head(
                    &fixture.exchange,
                    &fixture.exchange.plan_arc(),
                    Some(&observation),
                    None,
                    None,
                ),
                Err(ForwardingError::Header)
            ));
        }
        // A dropped record taints integrity but never disables the observer.
        assert_eq!(failures.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn request_mutation_failure_is_observed_before_any_request_head() {
        let network = network();
        let mutation = HeaderMutationBatch::new(vec![
            HeaderMutation::replace(
                HeaderMutationCondition::Always,
                http_access_types::HeaderName::new("x-trigger".to_owned()).unwrap(),
                b"x".to_vec(),
                vec![b'r'; 64 * 1024],
            )
            .unwrap(),
        ])
        .unwrap();
        let fixture = exchange_with_options_and_trailer_policy(
            "127.0.0.1:9".parse().unwrap(),
            None,
            HttpVersion::Http11,
            None,
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            vec![HeaderField::new(
                http_access_types::HeaderName::new("x-trigger".to_owned()).unwrap(),
                http_access_types::HeaderValue::new(vec![b'x'; 17]).unwrap(),
            )],
            vec![mutation],
            None,
            TrailerPolicy::Deny,
            None,
            &network,
        )
        .await;
        let failures = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(AtomicUsize::new(0));
        let observation = SharedForwardingObservation::new(Box::new(HeadPreparationObservation {
            failures: Arc::clone(&failures),
            heads: Arc::clone(&heads),
            fail_observation: false,
        }));

        assert!(matches!(
            build_request_head(
                &fixture.exchange,
                &fixture.exchange.plan_arc(),
                Some(&observation),
                None,
                None,
            ),
            Err(ForwardingError::Header)
        ));
        assert_eq!(failures.load(Ordering::SeqCst), 1);
        assert_eq!(heads.load(Ordering::SeqCst), 0);
    }

    async fn read_http_request_head<S>(stream: &mut S) -> Vec<u8>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut request = Vec::new();
        let mut byte = [0_u8; 1];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        request
    }

    async fn read_chunked_request_body<S>(stream: &mut S) -> Vec<u8>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut wire = Vec::new();
        let mut byte = [0_u8; 1];
        while !wire.ends_with(b"0\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            wire.push(byte[0]);
        }
        wire
    }

    struct PrefixThenPendingSource {
        phase: u8,
        dropped: Arc<AtomicUsize>,
    }

    impl BodySource for PrefixThenPendingSource {
        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            match self.phase {
                0 => {
                    self.phase = 1;
                    Poll::Ready(Ok(BodySourceEvent::Progress))
                }
                1 => {
                    self.phase = 2;
                    Poll::Ready(
                        budget
                            .copy_chunk(b"body-prefix")
                            .map(BodySourceEvent::Chunk),
                    )
                }
                _ => Poll::Pending,
            }
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<crate::RuntimeTrailers>, RuntimeError>> {
            Poll::Pending
        }
    }

    impl Drop for PrefixThenPendingSource {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    struct ObservedConnectEndStream {
        content: Vec<u8>,
        error_code: Option<String>,
        trailers: Vec<(String, Vec<u8>)>,
    }

    #[derive(Debug, Eq, PartialEq)]
    struct ObservedConnectMessage {
        source_attempt: SourceAttemptId,
        sequence: u64,
        kind: crate::StreamResponseMessageKind,
        payload: Vec<u8>,
        end_stream: Option<ObservedConnectEndStream>,
    }

    #[derive(Default)]
    struct FullDuplexConnectRecords {
        messages: Vec<ObservedConnectMessage>,
        client_cancelled_at_message: Vec<bool>,
        source_completions: Vec<crate::StreamResponseSourceCompletion>,
        client_cancelled_at_source_completion: Vec<bool>,
        request_drops_at_source_completion: Vec<usize>,
        delivery_completions: Vec<crate::StreamResponseDeliveryCompletion>,
    }

    struct FullDuplexConnectObserver {
        records: Arc<Mutex<FullDuplexConnectRecords>>,
        client_cancellation: ForwardingCancellation,
        request_drops: Arc<AtomicUsize>,
    }

    impl crate::StreamResponseObservation for FullDuplexConnectObserver {
        fn try_source_message(
            &mut self,
            message: crate::StreamResponseMessage<'_>,
        ) -> ObservationDelivery {
            let end_stream = message
                .end_stream()
                .map(|end_stream| ObservedConnectEndStream {
                    content: end_stream.content().to_vec(),
                    error_code: end_stream.error_code().map(str::to_owned),
                    trailers: end_stream
                        .trailers()
                        .iter()
                        .map(|field| {
                            (
                                field.name().as_str().to_owned(),
                                field.value().as_bytes().to_vec(),
                            )
                        })
                        .collect(),
                });
            let mut records = self.records.lock().unwrap();
            records.messages.push(ObservedConnectMessage {
                source_attempt: message.source_attempt_id(),
                sequence: message.sequence(),
                kind: message.kind(),
                payload: message.payload().to_vec(),
                end_stream,
            });
            records
                .client_cancelled_at_message
                .push(self.client_cancellation.is_cancelled());
            ObservationDelivery::Accepted
        }

        fn try_source_trailers(
            &mut self,
            _trailers: crate::StreamResponseTrailers<'_>,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn effective_mode(&self) -> Option<crate::StreamResponseEffectiveMode> {
            None
        }

        fn try_effective_message(
            &mut self,
            _message: crate::StreamResponseEffectiveMessage<'_>,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn view_complete(&mut self, _completion: crate::StreamResponseViewCompletion) {}

        fn source_complete(&mut self, completion: crate::StreamResponseSourceCompletion) {
            let mut records = self.records.lock().unwrap();
            records.source_completions.push(completion);
            records
                .client_cancelled_at_source_completion
                .push(self.client_cancellation.is_cancelled());
            records
                .request_drops_at_source_completion
                .push(self.request_drops.load(Ordering::SeqCst));
        }

        fn delivery_complete(&mut self, completion: crate::StreamResponseDeliveryCompletion) {
            self.records
                .lock()
                .unwrap()
                .delivery_completions
                .push(completion);
        }
    }

    struct FullDuplexPassiveAdmission;

    impl crate::PassiveObservationAdmission for FullDuplexPassiveAdmission {
        fn try_acquire_slot(&self) -> Option<Box<dyn Send>> {
            Some(Box::new(()))
        }

        fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
            Arc::new(crate::TestBodyStorageAccounting)
        }
    }

    fn connect_response_observation(
        records: Arc<Mutex<FullDuplexConnectRecords>>,
        client_cancellation: ForwardingCancellation,
        request_drops: Arc<AtomicUsize>,
    ) -> crate::ForwardingResponseProcessing {
        let observation = crate::StreamResponseObservationProcessing::new(
            crate::StreamFramingProfile::Connect,
            crate::StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
            Arc::new(FullDuplexPassiveAdmission),
            Box::new(FullDuplexConnectObserver {
                records,
                client_cancellation,
                request_drops,
            }),
        );
        crate::ForwardingResponseProcessing::new(None, None, None, Some(observation), None).unwrap()
    }

    fn connect_envelope(flags: u8, payload: &[u8]) -> Bytes {
        let mut wire = Vec::with_capacity(5 + payload.len());
        wire.push(flags);
        wire.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(payload);
        Bytes::from(wire)
    }

    async fn serve_early_connect_response(
        listener: TcpListener,
        response_sender: tokio::sync::oneshot::Sender<TestBodySender>,
        release_request: tokio::sync::oneshot::Receiver<()>,
        request_released: tokio::sync::oneshot::Sender<bool>,
    ) -> Result<(), hyper::Error> {
        let (stream, _) = listener.accept().await.unwrap();
        let response_sender = Arc::new(Mutex::new(Some(response_sender)));
        let release_request = Arc::new(Mutex::new(Some(release_request)));
        let request_released = Arc::new(Mutex::new(Some(request_released)));
        let service_sender = Arc::clone(&response_sender);
        let service_release = Arc::clone(&release_request);
        let service_released = Arc::clone(&request_released);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            let service_sender = Arc::clone(&service_sender);
            let release_request = service_release.lock().unwrap().take().unwrap();
            let request_released = service_released.lock().unwrap().take().unwrap();
            async move {
                tokio::spawn(async move {
                    let _ = release_request.await;
                    let mut request_body = request.into_body();
                    let reset = loop {
                        match request_body.frame().await {
                            Some(Ok(_)) => {}
                            Some(Err(_)) => break true,
                            None => break false,
                        }
                    };
                    let _ = request_released.send(reset);
                });
                let (sender, body) = TestBody::channel();
                let sent = service_sender.lock().unwrap().take().unwrap().send(sender);
                assert!(sent.is_ok());
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/connect+proto")
                        .body(body)
                        .unwrap(),
                )
            }
        });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
    }

    async fn serve_reset_connect_stream(
        listener: TcpListener,
        response_wire: Bytes,
        reset_request: tokio::sync::oneshot::Receiver<()>,
        request_reset: tokio::sync::oneshot::Sender<()>,
    ) -> Result<(), h2::Error> {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(stream).await?;
        let Some(request) = connection.accept().await else {
            panic!("the full-duplex request must reach the origin");
        };
        let (request, mut response) = request?;
        let request_body = request.into_body();
        let response_head = http::Response::builder()
            .status(200)
            .header("content-type", "application/connect+proto")
            .body(())
            .unwrap();
        let mut response_body = response.send_response(response_head, false)?;
        response_body.send_data(response_wire, false)?;

        tokio::pin!(reset_request);
        tokio::select! {
            reset = &mut reset_request => {
                let _ = reset;
            }
            accepted = connection.accept() => {
                panic!("the H2 connection ended before the synchronized reset: {accepted:?}");
            }
        }
        drop(request_body);
        response_body.send_reset(h2::Reason::CANCEL);
        let _ = request_reset.send(());
        let _ = tokio::time::timeout(Duration::from_millis(250), connection.accept()).await;
        Ok(())
    }

    async fn collect_downstream_response_and_trailers(
        response: &mut http::Response<crate::downstream_response::DownstreamResponseBody>,
    ) -> (Vec<u8>, Option<HeaderMap>) {
        let mut output = Vec::new();
        let mut trailers = None;
        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.unwrap();
            match frame.into_data() {
                Ok(mut data) => {
                    output.extend_from_slice(data.chunk());
                    let remaining = data.remaining();
                    data.advance(remaining);
                }
                Err(frame) => {
                    let Ok(frame_trailers) = frame.into_trailers() else {
                        panic!("an H2 terminal frame must contain trailers");
                    };
                    trailers = Some(frame_trailers);
                }
            }
        }
        (output, trailers)
    }

    async fn wait_for_connect_source_completion(records: &Arc<Mutex<FullDuplexConnectRecords>>) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while records.lock().unwrap().source_completions.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Connect source completion must not wait for request EOF");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn connect_end_stream_completes_before_request_eof_and_survives_later_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let request_drops = Arc::new(AtomicUsize::new(0));
        let request_body = RuntimeBody::new(
            Box::pin(PrefixThenPendingSource {
                phase: 0,
                dropped: Arc::clone(&request_drops),
            }),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 5_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock.clone(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
            Vec::new(),
            Some(request_body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let resource_drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            cancellation.clone(),
            Arc::clone(&resource_drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );
        let (response_sender_tx, response_sender_rx) = tokio::sync::oneshot::channel();
        let (release_request, release_request_rx) = tokio::sync::oneshot::channel();
        let (request_released, request_released_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_early_connect_response(
            listener,
            response_sender_tx,
            release_request_rx,
            request_released,
        ));

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            executor.execute(fixture.exchange, fixture.target, resources),
        )
        .await
        .expect("response head must not wait for the long-lived request body")
        .unwrap();
        assert_eq!(request_drops.load(Ordering::SeqCst), 0);

        let data_payload = b"response-data";
        let end_stream_content =
            br#"{"error":{"code":"unavailable"},"metadata":{"X-Usage":["23","24"]}}"#;
        let mut response_wire = connect_envelope(0, data_payload).to_vec();
        response_wire.extend_from_slice(&connect_envelope(0x02, end_stream_content));
        let mut response_sender = response_sender_rx.await.unwrap();
        response_sender
            .send_data(Bytes::from(response_wire.clone()))
            .await
            .unwrap();
        drop(response_sender);

        let records = Arc::new(Mutex::new(FullDuplexConnectRecords::default()));
        let processing = connect_response_observation(
            Arc::clone(&records),
            cancellation.clone(),
            Arc::clone(&request_drops),
        );
        let downstream = crate::downstream_response::processed_forwarded_response(
            response,
            Box::new(()),
            &HttpMethod::new("GET").unwrap(),
            HttpVersion::Http2,
            processing,
            clock,
            cancellation.clone(),
        )
        .await
        .unwrap();
        let downstream = Arc::new(Mutex::new(Some(downstream)));
        let (downstream_client_io, downstream_server_io) = tokio::io::duplex(4096);
        let downstream_serving = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_| {
                let response = downstream.lock().unwrap().take().unwrap();
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(downstream_server_io), service)
                .await
        });
        let (mut downstream_client, downstream_connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(downstream_client_io))
                .await
                .unwrap();
        let downstream_driver = tokio::spawn(downstream_connection);
        let downstream_request = Request::builder()
            .version(Version::HTTP_2)
            .uri("http://downstream.test/")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let mut downstream_response = downstream_client
            .send_request(downstream_request)
            .await
            .unwrap();
        let frame = downstream_response
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap();
        let Ok(mut published_data) = frame.into_data() else {
            panic!("the first downstream frame must carry the complete Connect response");
        };
        assert_eq!(published_data.chunk(), response_wire.as_slice());
        let remaining = published_data.remaining();
        published_data.advance(remaining);
        drop(published_data);
        wait_for_connect_source_completion(&records).await;

        {
            let records = records.lock().unwrap();
            assert_eq!(records.messages.len(), 2);
            assert_eq!(
                records.messages[0].kind,
                crate::StreamResponseMessageKind::Data
            );
            assert_eq!(records.messages[0].payload, data_payload);
            assert_eq!(
                records.messages[1].kind,
                crate::StreamResponseMessageKind::ConnectEndStream
            );
            assert_eq!(records.messages[1].payload, end_stream_content);
            let end_stream = records.messages[1].end_stream.as_ref().unwrap();
            assert_eq!(end_stream.content, end_stream_content);
            assert_eq!(end_stream.error_code.as_deref(), Some("unavailable"));
            assert_eq!(
                end_stream.trailers,
                [
                    ("x-usage".to_owned(), b"23".to_vec()),
                    ("x-usage".to_owned(), b"24".to_vec()),
                ]
            );
            let completion = records.source_completions[0];
            assert_eq!(records.source_completions.len(), 1);
            assert_eq!(
                completion.source_attempt_id(),
                records.messages[0].source_attempt
            );
            assert_eq!(
                completion.source_attempt_id(),
                records.messages[1].source_attempt
            );
            assert_eq!(completion.sequence(), 3);
            assert_eq!(completion.last_sequence(), Some(2));
            assert_eq!(
                completion.outcome(),
                crate::ForwardingSourceOutcome::Complete
            );
            assert_eq!(
                completion.integrity(),
                crate::ObservationIntegrity::Complete
            );
            assert_eq!(completion.dropped_count(), 0);
            assert_eq!(records.client_cancelled_at_message, [false, false]);
            assert_eq!(records.client_cancelled_at_source_completion, [false]);
            assert_eq!(records.request_drops_at_source_completion, [0]);
        }

        // Reset the still-live request half after the response actor has
        // published its checked end, but before the downstream consumer polls
        // that end. The request-side failure must not poison buffered response
        // data or the authoritative response completion.
        let reset_observed = tokio::spawn({
            let cancellation = cancellation.clone();
            async move { cancellation.cancelled().await }
        });
        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(1), reset_observed)
            .await
            .expect("the later client reset must be observed")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while request_drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the later client reset must release the live request source");
        assert_eq!(request_drops.load(Ordering::SeqCst), 1);
        assert!(release_request.send(()).is_ok());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), request_released_rx)
                .await
                .expect("the origin must observe the later request-stream reset")
                .unwrap(),
            "the active origin request stream ended without RST_STREAM"
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(250),
                downstream_response.into_body().collect(),
            )
            .await
            .expect("response EOF must survive a later request-half reset")
            .unwrap()
            .to_bytes()
            .is_empty()
        );
        drop(downstream_client);
        tokio::time::timeout(Duration::from_secs(1), downstream_driver)
            .await
            .expect("downstream H2 client driver closes")
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), downstream_serving)
            .await
            .expect("downstream H2 server closes")
            .unwrap()
            .unwrap();
        let server_result = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("the full-duplex origin connection must close")
            .unwrap();
        assert!(
            server_result.is_ok(),
            "unexpected H2 server failure: {server_result:?}"
        );
        let settled = tokio::time::timeout(Duration::from_secs(1), async {
            while records.lock().unwrap().delivery_completions.is_empty()
                || outcomes.lock().unwrap().is_empty()
                || resource_drops.load(Ordering::SeqCst) != 2
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            settled.is_ok(),
            "processed response delivery and resources settle exactly once: delivery={}, outcomes={:?}, drops={}",
            records.lock().unwrap().delivery_completions.len(),
            *outcomes.lock().unwrap(),
            resource_drops.load(Ordering::SeqCst),
        );
        {
            let records = records.lock().unwrap();
            assert_eq!(records.source_completions.len(), 1);
            assert_eq!(
                records.source_completions[0].outcome(),
                crate::ForwardingSourceOutcome::Complete,
                "a later request reset must not replace authoritative response completion"
            );
            assert_eq!(records.delivery_completions.len(), 1);
            let delivery = records.delivery_completions[0];
            assert_eq!(
                delivery.outcome(),
                crate::StreamResponseDeliveryOutcome::Delivered
            );
            assert_eq!(delivery.delivered_messages(), 1);
            assert!(delivery.delivered_connect_end_stream());
            assert!(!delivery.delivered_trailers());
        }
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(resource_drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_h2_response_end_never_waits_for_request_eof_with_or_without_trailers() {
        for trailer_value in [None, Some("complete")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = network();
            let clock = TestClock::running();
            let request_drops = Arc::new(AtomicUsize::new(0));
            let request_body = RuntimeBody::new(
                Box::pin(PrefixThenPendingSource {
                    phase: 0,
                    dropped: Arc::clone(&request_drops),
                }),
                BodyBounds::new(1024, 1024, 1024, 0, 0, 5_000).unwrap(),
                clock.clone(),
                crate::test_body_budget(4096).unwrap(),
                10_000,
            )
            .unwrap();
            let fixture = exchange_with_options(
                listener.local_addr().unwrap(),
                None,
                HttpVersion::Http2,
                Some(BodyFraming::Http2Stream),
                clock,
                SnapshotIdentity::new(),
                None,
                HttpProtocol::Http2,
                Route::direct_origin(),
                TransportSecurity::Cleartext,
                StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
                Vec::new(),
                Some(request_body),
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let cancellation = fixture.cancellation.clone();
            let drops = Arc::new(AtomicUsize::new(0));
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let abandons = Arc::new(AtomicUsize::new(0));
            let resources = resources(
                fixture.exchange.plan(),
                cancellation.clone(),
                Arc::clone(&drops),
                Arc::clone(&outcomes),
                Arc::clone(&abandons),
            );
            let (response_sender_tx, response_sender_rx) = tokio::sync::oneshot::channel();
            let (release_request, release_request_rx) = tokio::sync::oneshot::channel();
            let (request_released, request_released_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_early_connect_response(
                listener,
                response_sender_tx,
                release_request_rx,
                request_released,
            ));

            let response = executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap();
            let mut response_sender = response_sender_rx.await.unwrap();
            response_sender
                .send_data(Bytes::from_static(b"ordinary-response"))
                .await
                .unwrap();
            if let Some(trailer_value) = trailer_value {
                let mut trailers = HeaderMap::new();
                trailers.insert("x-finished", HeaderValue::from_static(trailer_value));
                response_sender.send_trailers(trailers).await.unwrap();
            } else {
                drop(response_sender);
            }

            let mut downstream = crate::downstream_response::forwarded_response(
                response,
                Box::new(()),
                &HttpMethod::new("GET").unwrap(),
                HttpVersion::Http2,
            )
            .await
            .unwrap();
            let (body, trailers) = tokio::time::timeout(
                Duration::from_millis(250),
                collect_downstream_response_and_trailers(&mut downstream),
            )
            .await
            .expect("ordinary H2 response EOF must not wait for request EOF");
            assert_eq!(body, b"ordinary-response");
            match trailer_value {
                Some(value) => assert_eq!(
                    trailers
                        .as_ref()
                        .and_then(|trailers| trailers.get("x-finished"))
                        .map(HeaderValue::as_bytes),
                    Some(value.as_bytes())
                ),
                None => assert!(trailers.is_none()),
            }
            assert_eq!(request_drops.load(Ordering::SeqCst), 0);
            drop(downstream);

            cancellation.cancel();
            tokio::time::timeout(Duration::from_secs(1), async {
                while request_drops.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("request cancellation releases the live source");
            assert!(release_request.send(()).is_ok());
            assert!(
                tokio::time::timeout(Duration::from_secs(1), request_released_rx)
                    .await
                    .expect("origin observes request reset")
                    .unwrap()
            );
            assert!(server.await.unwrap().is_ok());
            tokio::time::timeout(Duration::from_secs(1), async {
                while outcomes.lock().unwrap().is_empty() || drops.load(Ordering::SeqCst) != 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("ordinary response terminal and resources settle exactly once");
            assert_eq!(
                *outcomes.lock().unwrap(),
                [ForwardingTerminalOutcome::Completed]
            );
            assert_eq!(abandons.load(Ordering::SeqCst), 0);
            assert_eq!(drops.load(Ordering::SeqCst), 2);
        }
    }

    struct RequestDeliveryRecorder(Arc<Mutex<Vec<crate::StreamRequestDeliveryOutcome>>>);

    impl crate::StreamRequestObservation for RequestDeliveryRecorder {
        fn try_source_message(
            &mut self,
            _message: crate::StreamRequestMessage<'_>,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn effective_mode(&self) -> Option<crate::StreamRequestEffectiveMode> {
            None
        }

        fn try_effective_message(
            &mut self,
            _message: crate::StreamRequestEffectiveMessage<'_>,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn view_complete(&mut self, _completion: crate::StreamRequestViewCompletion) {}

        fn source_complete(&mut self, _completion: crate::StreamRequestSourceCompletion) {}

        fn delivery_complete(&mut self, completion: crate::StreamRequestDeliveryCompletion) {
            self.0.lock().unwrap().push(completion.outcome());
        }
    }

    // A passive request observer follows its exchange's cancellation, not the
    // lifetime of the request body that feeds it. The exchange is cancelled
    // while its owner is not being polled, so nothing aborts the origin
    // connection: the request body stays live and its feed stays open.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn passive_request_observer_follows_exchange_cancellation_while_its_feed_is_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let request_drops = Arc::new(AtomicUsize::new(0));
        let request_body = RuntimeBody::new(
            Box::pin(PrefixThenPendingSource {
                phase: 0,
                dropped: Arc::clone(&request_drops),
            }),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 5_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
            Vec::new(),
            Some(request_body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let resources = resources(
            fixture.exchange.plan(),
            cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        // The origin accepts the request head and never answers.
        let (request_seen, request_seen_rx) = tokio::sync::oneshot::channel();
        let (release_origin, release_origin_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let request = connection
                .accept()
                .await
                .expect("the request reaches the origin")
                .unwrap();
            assert!(request_seen.send(()).is_ok());
            tokio::select! {
                _ = release_origin_rx => {}
                () = async { while connection.accept().await.is_some() {} } => {}
            }
            drop(request);
        });
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let observation = crate::StreamRequestObservationProcessing::new(
            crate::StreamFramingProfile::Grpc,
            crate::StreamRequestLimits::new(4, 1024, 1024).unwrap(),
            Arc::new(crate::StreamRequestObservationAdmission::new(1, 64 * 1024).unwrap()),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            Box::new(RequestDeliveryRecorder(Arc::clone(&deliveries))),
        );
        let mut running = Box::pin(executor.execute_with_request_stream_observation(
            fixture.exchange,
            fixture.target,
            resources,
            None,
            observation,
        ));
        // Drive the exchange until the origin holds its request. From here it
        // only waits for a response head, and is not polled again until the
        // observer has reported.
        tokio::select! {
            biased;
            _ = &mut running => panic!("the origin never answers"),
            seen = request_seen_rx => seen.unwrap(),
        }
        assert_eq!(
            *deliveries.lock().unwrap(),
            [] as [crate::StreamRequestDeliveryOutcome; 0]
        );

        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(1), async {
            while deliveries.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the passive request observer follows its exchange's cancellation");
        assert_eq!(
            *deliveries.lock().unwrap(),
            [crate::StreamRequestDeliveryOutcome::Cancelled]
        );
        assert_eq!(
            request_drops.load(Ordering::SeqCst),
            0,
            "the request body, and so the observer's feed, must still be live"
        );

        assert!(matches!(running.await, Err(ForwardingError::Cancelled)));
        tokio::time::timeout(Duration::from_secs(1), async {
            while request_drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the cancelled exchange releases its request body");
        let _ = release_origin.send(());
        server.await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn request_reset_before_connect_terminal_keeps_response_source_incomplete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let request_drops = Arc::new(AtomicUsize::new(0));
        let request_body = RuntimeBody::new(
            Box::pin(PrefixThenPendingSource {
                phase: 0,
                dropped: Arc::clone(&request_drops),
            }),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 5_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock.clone(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
            Vec::new(),
            Some(request_body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let resources = resources(
            fixture.exchange.plan(),
            cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let (reset_request, reset_request_rx) = tokio::sync::oneshot::channel();
        let (request_reset, request_reset_rx) = tokio::sync::oneshot::channel();
        let response_wire = connect_envelope(0, b"response-data");
        let server = tokio::spawn(serve_reset_connect_stream(
            listener,
            response_wire.clone(),
            reset_request_rx,
            request_reset,
        ));

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            executor.execute(fixture.exchange, fixture.target, resources),
        )
        .await
        .expect("response head must not wait for the long-lived request body")
        .unwrap();

        let records = Arc::new(Mutex::new(FullDuplexConnectRecords::default()));
        let processing = connect_response_observation(
            Arc::clone(&records),
            cancellation.clone(),
            Arc::clone(&request_drops),
        );
        let mut downstream = crate::downstream_response::processed_forwarded_response(
            response,
            Box::new(()),
            &HttpMethod::new("GET").unwrap(),
            HttpVersion::Http2,
            processing,
            clock,
            cancellation.clone(),
        )
        .await
        .unwrap();
        let frame = downstream.body_mut().frame().await.unwrap().unwrap();
        let Ok(mut data) = frame.into_data() else {
            panic!("the first downstream frame must carry Connect data");
        };
        assert_eq!(data.chunk(), response_wire.as_ref());
        let remaining = data.remaining();
        data.advance(remaining);
        drop(data);
        {
            let records = records.lock().unwrap();
            assert_eq!(records.messages.len(), 1);
            assert!(
                records.source_completions.is_empty(),
                "response usage must remain incomplete before a logical or transport terminal"
            );
        }

        assert!(reset_request.send(()).is_ok());
        tokio::time::timeout(Duration::from_secs(1), request_reset_rx)
            .await
            .expect("the origin must acknowledge its request-stream reset")
            .unwrap();

        wait_for_connect_source_completion(&records).await;
        {
            let records = records.lock().unwrap();
            assert_eq!(records.messages.len(), 1);
            assert_eq!(
                records.messages[0].kind,
                crate::StreamResponseMessageKind::Data
            );
            assert!(records.messages[0].end_stream.is_none());
            assert_eq!(records.source_completions.len(), 1);
            assert_eq!(
                records.source_completions[0].outcome(),
                crate::ForwardingSourceOutcome::TransportFailure
            );
            assert_eq!(records.client_cancelled_at_message, [false]);
            assert_eq!(records.client_cancelled_at_source_completion, [false]);
            assert_eq!(records.request_drops_at_source_completion, [1]);
        }

        drop(downstream);
        cancellation.cancel();
        let server_result = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("the reset full-duplex origin connection must close")
            .unwrap();
        assert!(
            server_result.is_ok(),
            "unexpected H2 server failure: {server_result:?}"
        );
    }

    struct UndeclaredTrailerSource;

    impl BodySource for UndeclaredTrailerSource {
        fn poll_next(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            Poll::Ready(Ok(BodySourceEvent::End))
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            let mut copy = match budget.begin_trailer_copy(1, 7) {
                Ok(copy) => copy,
                Err(error) => return Poll::Ready(Err(error)),
            };
            if let Err(error) = copy
                .start_field("x-test", 1)
                .and_then(|()| copy.push_value_fragment(b"x"))
                .and_then(|()| copy.finish_field())
            {
                return Poll::Ready(Err(error));
            }
            copy.poll_finish(context).map(|result| result.map(Some))
        }
    }

    struct FailingBodySource {
        error: RuntimeError,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
    }

    impl BodySource for FailingBodySource {
        fn poll_next(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            if let Some(gate) = self.gate.as_mut() {
                match Pin::new(gate).poll(context) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(_) => self.gate = None,
                }
            }
            Poll::Ready(Err(self.error))
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(Ok(None))
        }
    }

    fn failing_runtime_body(
        error: RuntimeError,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
        clock: Arc<dyn Clock>,
    ) -> RuntimeBody {
        RuntimeBody::new(
            Box::pin(FailingBodySource { error, gate }),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock,
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap()
    }

    struct FlushPendingIo<S> {
        inner: S,
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FlushPendingIo<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(context, buffer)
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FlushPendingIo<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(context, buffer)
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_upgrade_over_stream<S>(
        network: Arc<ForwardingNetworkGuard>,
        fixture: ExchangeFixture,
        stream: S,
        drops: Arc<AtomicUsize>,
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    ) -> Result<ForwardingResponse, ForwardingError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        send_upgrade_over_stream_with_terminal(
            network,
            fixture,
            stream,
            drops,
            ForwardingTerminalOwner::new(RecordingTerminal { outcomes, abandons }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_upgrade_over_stream_with_terminal<S>(
        network: Arc<ForwardingNetworkGuard>,
        fixture: ExchangeFixture,
        stream: S,
        drops: Arc<AtomicUsize>,
        terminal_owner: ForwardingTerminalOwner,
    ) -> Result<ForwardingResponse, ForwardingError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let _executor = executor(network, &fixture);
        let plan = fixture.exchange.plan_arc();
        let clock = fixture.exchange.clock();
        let absolute_deadline = fixture.exchange.absolute_deadline_millis();
        let prepared = build_request_head(&fixture.exchange, &plan, None, None, None)?;
        let framing = fixture.exchange.facts().body().framing();
        let body = ForwardingRequestBody::new(fixture.exchange, None, None);
        let request = private_request(prepared, body, framing)?;
        let mut admission = Some(ForwardingAdmission::new(
            &plan,
            Arc::new(crate::TestBodyStorageAccounting),
            DropProbe(Arc::clone(&drops)),
        ));
        let mut retention = Some(ForwardingRetention::new(&plan, DropProbe(drops)));
        let mut terminal = Some(terminal_owner);
        let upgrade_handshake = upgrade_handshake(&plan).await;
        let result = ForwardingExecutor::send_upgrade(
            Box::new(stream),
            request,
            plan,
            None,
            &mut admission,
            &mut retention,
            fixture.cancellation,
            &mut terminal,
            None,
            upgrade_handshake,
            Vec::new(),
            None,
            None,
            Arc::clone(&clock),
            absolute_deadline,
            absolute_deadline,
            Arc::new(AtomicU16::new(0)),
        )
        .await;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                finish_early_terminal(&mut terminal, None, error, clock).await;
                Err(error)
            }
        }
    }

    async fn read_request_and_respond(listener: TcpListener, response: &'static [u8]) -> Vec<u8> {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                return request;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        stream.write_all(response).await.unwrap();
        stream.shutdown().await.unwrap();
        request
    }

    async fn serve_h2_response(listener: TcpListener) -> String {
        serve_h2_response_with_trailer(listener, "x-result", "done").await
    }

    #[tokio::test]
    async fn h2_origin_driver_cleanup_closes_peer_after_joining_spawned_tasks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(|_| async move {
                Ok::<_, std::convert::Infallible>(http::Response::new(TestBody::empty()))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });

        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let limits = ResponseTrailerLimits {
            headers: 16,
            bytes: 8 * 1024,
            h2_header_list_bytes: 16 * 1024,
        };
        let (mut sender, driver) =
            establish_origin_connection::<TestBody>(Box::new(stream), HttpProtocol::Http2, limits)
                .await
                .unwrap();
        let request = Request::builder()
            .version(Version::HTTP_2)
            .uri(format!("http://{address}/"))
            .body(TestBody::empty())
            .unwrap();
        sender
            .send_request(request)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
        drop(sender);

        let cancellation = ForwardingCancellation::new();
        let clock = TestClock::running();
        let deadline = clock.monotonic_millis().saturating_add(5_000);
        driver
            .abort_and_join(&cancellation, clock, deadline)
            .await
            .expect("H2 origin driver cleanup joins every spawned task");
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("H2 origin peer observes closure before driver cleanup returns")
            .unwrap();
    }

    async fn serve_h2_response_with_trailer(
        listener: TcpListener,
        trailer_name: &'static str,
        trailer_value: &'static str,
    ) -> String {
        let (stream, _) = listener.accept().await.unwrap();
        let requested_uri = Arc::new(Mutex::new(None));
        let service_uri = Arc::clone(&requested_uri);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            *service_uri
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(request.uri().to_string());
            async move {
                let (mut sender, body) = TestBody::channel();
                tokio::spawn(async move {
                    sender
                        .send_data(bytes::Bytes::from_static(b"hello"))
                        .await
                        .unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert(trailer_name, HeaderValue::from_static(trailer_value));
                    sender.send_trailers(trailers).await.unwrap();
                });
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(200)
                        .header("x-origin", "test")
                        .body(body)
                        .unwrap(),
                )
            }
        });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
        requested_uri
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap()
    }

    async fn receive_h2_trailers_at_header_list_boundary(
        trailer_value_len: usize,
        header_list_bytes: u32,
    ) -> Result<Option<HeaderMap>, hyper::Error> {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_| async move {
                let (mut sender, body) = TestBody::channel();
                tokio::spawn(async move {
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        "x",
                        HeaderValue::from_bytes(&vec![b'a'; trailer_value_len]).unwrap(),
                    );
                    let _ = sender.send_trailers(trailers).await;
                });
                Ok::<_, std::convert::Infallible>(http::Response::new(body))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder.max_header_list_size(header_list_bytes);
        let (mut sender, connection) = builder.handshake(TokioIo::new(client_io)).await?;
        let driver = tokio::spawn(connection);
        let request = Request::builder()
            .version(Version::HTTP_2)
            .uri("http://origin.test/")
            .body(TestBody::empty())
            .unwrap();
        let mut response = sender.send_request(request).await?;
        let trailers = response
            .body_mut()
            .collect()
            .await
            .map(|collected| collected.trailers().cloned());
        drop(response);
        drop(sender);
        let _ = driver.await;
        server.await.unwrap();
        trailers
    }

    async fn serve_h2_capture(
        listener: TcpListener,
        calls: Arc<AtomicUsize>,
        captured: tokio::sync::oneshot::Sender<HeaderMap>,
    ) {
        let (stream, _) = listener.accept().await.unwrap();
        let captured = Arc::new(Mutex::new(Some(captured)));
        let service_capture = Arc::clone(&captured);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            calls.fetch_add(1, Ordering::SeqCst);
            if let Some(sender) = service_capture.lock().unwrap().take() {
                let _ = sender.send(request.headers().clone());
            }
            async move {
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(200)
                        .body(TestBody::empty())
                        .unwrap(),
                )
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    #[derive(Debug)]
    #[cfg(feature = "dev-harness")]
    struct CapturedRequest {
        version: Version,
        uri: String,
        headers: HeaderMap,
    }

    #[cfg(feature = "dev-harness")]
    async fn serve_http1_capture<S>(stream: &mut S) -> CapturedRequest
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let head = String::from_utf8(read_http_request_head(stream).await).unwrap();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap();
        let mut request_parts = request_line.split_whitespace();
        assert_eq!(request_parts.next(), Some("GET"));
        let uri = request_parts.next().unwrap().to_owned();
        assert_eq!(request_parts.next(), Some("HTTP/1.1"));
        let mut headers = HeaderMap::new();
        for line in lines.filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value.trim().as_bytes()).unwrap(),
            );
        }
        if headers
            .get(http::header::TRANSFER_ENCODING)
            .is_some_and(|value| value == "chunked")
        {
            read_chunked_request_body(stream).await;
        } else if let Some(length) = headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
        {
            let mut body = vec![0_u8; length];
            stream.read_exact(&mut body).await.unwrap();
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        CapturedRequest {
            version: Version::HTTP_11,
            uri,
            headers,
        }
    }

    #[cfg(feature = "dev-harness")]
    async fn serve_selected_protocol<S>(mut stream: S, protocol: HttpProtocol) -> CapturedRequest
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        if protocol == HttpProtocol::Http1 {
            let captured = serve_http1_capture(&mut stream).await;
            stream.shutdown().await.unwrap();
            return captured;
        }
        let captured = Arc::new(Mutex::new(None));
        let service_capture = Arc::clone(&captured);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            *service_capture.lock().unwrap() = Some(CapturedRequest {
                version: request.version(),
                uri: request.uri().to_string(),
                headers: request.headers().clone(),
            });
            async move {
                let response = http::Response::new(TestBody::empty());
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
        captured.lock().unwrap().take().unwrap()
    }

    #[cfg(feature = "dev-harness")]
    async fn accept_parent_connect<S>(stream: &mut S) -> String
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let head = String::from_utf8(read_http_request_head(stream).await).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        head
    }

    #[cfg(feature = "dev-harness")]
    #[derive(Default)]
    struct TopologyOverrides {
        parent_bearer: Option<&'static [u8]>,
        upstream_authority: Option<&'static str>,
        observed_sni: Option<Arc<Mutex<Option<String>>>>,
        selected_pool_route: bool,
    }

    #[cfg(feature = "dev-harness")]
    #[allow(clippy::too_many_lines)]
    async fn run_topology(
        topology: TestTopology,
        selected: HttpProtocol,
        ingress: HttpVersion,
        with_credentials: bool,
    ) -> (CapturedRequest, Option<String>, Arc<AtomicUsize>) {
        run_topology_with_parent_presentation(
            topology,
            selected,
            ingress,
            with_credentials,
            TopologyOverrides::default(),
        )
        .await
    }

    #[cfg(feature = "dev-harness")]
    #[allow(clippy::too_many_lines)]
    async fn run_topology_with_parent_presentation(
        topology: TestTopology,
        selected: HttpProtocol,
        ingress: HttpVersion,
        with_credentials: bool,
        overrides: TopologyOverrides,
    ) -> (CapturedRequest, Option<String>, Arc<AtomicUsize>) {
        let TopologyOverrides {
            parent_bearer,
            upstream_authority,
            observed_sni,
            selected_pool_route,
        } = overrides;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let origin_tls = matches!(
            topology,
            TestTopology::DirectTls
                | TestTopology::EndpointHttpToHttps
                | TestTopology::EndpointHttpsToHttps
                | TestTopology::HttpParentTls
                | TestTopology::HttpsParentTls
        );
        let logical_tls = matches!(
            topology,
            TestTopology::DirectTls
                | TestTopology::EndpointHttpsToHttp
                | TestTopology::EndpointHttpsToHttps
                | TestTopology::HttpParentTls
                | TestTopology::HttpsParentTls
        );
        let parent_tls = matches!(
            topology,
            TestTopology::HttpsParentClear | TestTopology::HttpsParentTls
        );
        let origin_scheme = if logical_tls {
            HttpScheme::Https
        } else {
            HttpScheme::Http
        };
        let origin = semantic_url(
            origin_scheme,
            "origin.example",
            if logical_tls { 443 } else { 8080 },
            "/canonical",
        );
        let parent_scheme = if parent_tls {
            HttpScheme::Https
        } else {
            HttpScheme::Http
        };
        let parent = CanonicalUrl::new(
            parent_scheme,
            CanonicalAuthority::new(
                parent_scheme,
                CanonicalHost::new("parent.example".to_owned()).unwrap(),
                if parent_tls { 8443 } else { 8081 },
            )
            .unwrap(),
            "/",
            None,
        )
        .unwrap();
        let route = if matches!(
            topology,
            TestTopology::DirectClear | TestTopology::DirectTls
        ) {
            Route::direct_origin()
        } else if matches!(
            topology,
            TestTopology::EndpointHttpToHttp
                | TestTopology::EndpointHttpToHttps
                | TestTopology::EndpointHttpsToHttp
                | TestTopology::EndpointHttpsToHttps
        ) {
            let named = http_access_types::NamedDirectConnectEndpoint::new(
                http_access_types::DirectEndpointId::new("topology-backend").unwrap(),
                http_access_types::DirectConnectEndpoint::new(
                    CanonicalHost::new("physical.example").unwrap(),
                    std::num::NonZeroU16::new(8443).unwrap(),
                )
                .unwrap(),
                if origin_tls {
                    http_access_types::DirectEndpointTransport::Https
                } else {
                    http_access_types::DirectEndpointTransport::Http
                },
                upstream_authority.map(|host| {
                    http_access_types::DirectEndpointUpstreamAuthority::new(
                        CanonicalHost::new(host).unwrap(),
                    )
                    .unwrap()
                }),
            );
            if selected_pool_route {
                Route::selected_pool_member(SelectedDirectEndpoint::new(
                    EndpointPoolId::new("topology-pool").unwrap(),
                    EndpointDistributionPolicyId::new("topology-policy").unwrap(),
                    named,
                ))
            } else {
                Route::direct_endpoint(named)
            }
        } else if parent_bearer.is_some() {
            Route::AclProxyParent {
                target: parent.clone(),
                security: if parent_tls {
                    TransportSecurity::Tls(ClientTlsIntent::new(
                        parent.authority().host().clone(),
                        TlsTrust::Insecure,
                    ))
                } else {
                    TransportSecurity::Cleartext
                },
            }
        } else {
            Route::GenericParent {
                target: parent.clone(),
                security: if parent_tls {
                    TransportSecurity::Tls(ClientTlsIntent::new(
                        parent.authority().host().clone(),
                        TlsTrust::Insecure,
                    ))
                } else {
                    TransportSecurity::Cleartext
                },
            }
        };
        let origin_security = if origin_tls {
            TransportSecurity::Tls(ClientTlsIntent::new(
                upstream_authority.map_or_else(
                    || origin.authority().host().clone(),
                    |host| CanonicalHost::new(host).unwrap(),
                ),
                TlsTrust::Insecure,
            ))
        } else {
            TransportSecurity::Cleartext
        };
        let facts = ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap();
        let harness = ForwardingDevHarness::new(facts);
        let network = Arc::new(
            match route.direct_target() {
                Some(http_access_types::DirectConnectTarget::Origin) => {
                    harness.map_prebound(&origin, endpoint).unwrap()
                }
                Some(http_access_types::DirectConnectTarget::Endpoint(named)) => harness
                    .map_direct_endpoint(named.endpoint(), endpoint)
                    .unwrap(),
                Some(http_access_types::DirectConnectTarget::SelectedPoolMember(selected)) => {
                    harness
                        .map_direct_endpoint(selected.endpoint().endpoint(), endpoint)
                        .unwrap()
                }
                None => harness.map_local_parent(&parent, endpoint).unwrap(),
            }
            .into_standalone_guard(),
        );
        let identity = SnapshotIdentity::new();
        let reference = with_credentials.then(|| {
            CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1).unwrap()
        });
        let fixture = exchange_with_options(
            endpoint,
            Some(origin.clone()),
            ingress,
            None,
            TestClock::running(),
            identity,
            reference.as_ref(),
            selected,
            route.clone(),
            origin_security,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            None,
            &network,
        )
        .await;
        let routes = match route.direct_target() {
            Some(http_access_types::DirectConnectTarget::Endpoint(named)) => {
                AllowedForwardingRoutes::new(
                    fixture.snapshot.identity().clone(),
                    Route::direct_origin(),
                    AllowedForwardingRouteSet::new(
                        vec![
                            http_access_types::DirectEndpointDefinition::try_from(named.clone())
                                .unwrap(),
                        ],
                        Vec::new(),
                    ),
                )
                .unwrap()
            }
            Some(http_access_types::DirectConnectTarget::SelectedPoolMember(selected)) => {
                let policy = EndpointDistributionPolicy::weighted_rendezvous_v1(
                    selected.distribution_policy_id().clone(),
                    EndpointDistributionUnavailable::NextEligible,
                );
                let pool = EndpointPool::new(
                    selected.pool_id().clone(),
                    policy,
                    vec![EndpointPoolMember::new(
                        http_access_types::DirectEndpointDefinition::try_from(
                            selected.endpoint().clone(),
                        )
                        .unwrap(),
                        EndpointMemberWeight::new(1).unwrap(),
                        false,
                    )],
                )
                .unwrap();
                AllowedForwardingRoutes::new(
                    fixture.snapshot.identity().clone(),
                    Route::direct_origin(),
                    AllowedForwardingRouteSet::new(Vec::new(), vec![pool]),
                )
                .unwrap()
            }
            Some(http_access_types::DirectConnectTarget::Origin) | None => {
                allowed_routes(&fixture.snapshot, route.clone())
            }
        };
        let executor = ForwardingExecutor::activate(
            Arc::clone(&network),
            HttpProtocolSet::new(vec![selected]).unwrap(),
            TlsTrust::Insecure,
            routes,
            parent_bearer.map(|bearer| {
                ParentProxyAuthentication::AclProxy(AclProxyParentPresentation::new(
                    SensitiveBearer::new(bearer).unwrap(),
                ))
            }),
            None,
            &fixture.snapshot,
            &ForwardingCancellation::new(),
        )
        .unwrap();
        let (nested_release, nested_released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            match topology {
                TestTopology::DirectClear
                | TestTopology::EndpointHttpToHttp
                | TestTopology::EndpointHttpsToHttp
                | TestTopology::HttpParentClear => {
                    (serve_selected_protocol(stream, selected).await, None)
                }
                TestTopology::DirectTls
                | TestTopology::EndpointHttpToHttps
                | TestTopology::EndpointHttpsToHttps
                | TestTopology::HttpsParentClear => {
                    let tls = accept_test_tls(stream, selected).await;
                    if let Some(observed_sni) = observed_sni {
                        *observed_sni.lock().unwrap() =
                            tls.get_ref().1.server_name().map(str::to_owned);
                    }
                    (serve_selected_protocol(tls, selected).await, None)
                }
                TestTopology::HttpParentTls => {
                    let mut stream = stream;
                    let connect = accept_parent_connect(&mut stream).await;
                    let tls = accept_test_tls(stream, selected).await;
                    (serve_selected_protocol(tls, selected).await, Some(connect))
                }
                TestTopology::HttpsParentTls => {
                    let mut outer = accept_test_tls(stream, HttpProtocol::Http1).await;
                    let connect = accept_parent_connect(&mut outer).await;
                    let mut inner = accept_test_tls(outer, selected).await;
                    if selected == HttpProtocol::Http1 {
                        let captured = serve_http1_capture(&mut inner).await;
                        inner.get_mut().1.send_close_notify();
                        inner.flush().await.unwrap();
                        let _ = nested_released.await;
                        (captured, Some(connect))
                    } else {
                        (
                            serve_selected_protocol(inner, selected).await,
                            Some(connect),
                        )
                    }
                }
            }
        });
        let credential_calls = Arc::new(AtomicUsize::new(0));
        let mut execution_resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        if let Some(reference) = reference {
            execution_resources = execution_resources.with_credentials(static_credentials(
                fixture.exchange.plan_arc(),
                reference,
                b"nested-secret".to_vec(),
                Arc::clone(&credential_calls),
            ));
        }
        let outcome = executor
            .execute(fixture.exchange, fixture.target, execution_resources)
            .await
            .unwrap();
        finish_empty_response(outcome).await;
        let _ = nested_release.send(());
        let (captured, connect) = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        (captured, connect, credential_calls)
    }

    async fn finish_empty_response(response: ForwardingResponse) -> ForwardingResponseHead {
        let (head, mut body) = response.into_parts().expect("expected ordinary response");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        head
    }

    async fn finish_upgrade_response(response: ForwardingResponse) -> ForwardingResponseHead {
        let (head, state) = response.into_state();
        let ForwardingResponseState::Upgrade(upgrade) = state else {
            panic!("expected switching response");
        };
        let PrivateUpstreamUpgrade {
            on_upgrade,
            driver,
            admission,
            retention,
            cancellation,
            mut terminal,
            body_errors,
            observation: _,
            handshake,
            downstream_extension_headers: _,
            request_extension_headers: _,
            response_extension_headers: _,
            downstream_abort: _,
            clock,
            absolute_deadline,
        } = *upgrade;
        let mut upstream = TokioIo::new(on_upgrade.await.unwrap());
        upstream.shutdown().await.unwrap();
        drop(upstream);
        join_response_driver(
            driver,
            &cancellation,
            clock,
            absolute_deadline,
            Some(&body_errors),
        )
        .await
        .unwrap();
        terminal
            .begin_finish(ForwardingTerminalOutcome::Completed)
            .unwrap()
            .await
            .unwrap();
        terminal.complete();
        drop((admission, retention, handshake));
        head
    }

    fn expect_error(result: &Result<ForwardingResponse, ForwardingError>) -> ForwardingError {
        match result {
            Ok(_) => panic!("forwarding unexpectedly succeeded"),
            Err(error) => *error,
        }
    }

    async fn assert_cancelled_driver_join_terminal() {
        let cancellation = ForwardingCancellation::new();
        let task_cancellation = cancellation.clone();
        let clock = TestClock::running();
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let task_outcomes = Arc::clone(&outcomes);
        let abandons = Arc::new(AtomicUsize::new(0));
        let task_abandons = Arc::clone(&abandons);
        let join = tokio::spawn(async move {
            let driver = ForwardingResponseDriver::spawn(std::future::pending());
            let error =
                join_response_driver(driver, &task_cancellation, clock.clone(), 10_000, None)
                    .await
                    .unwrap_err();
            let mut terminal = Some(ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: task_outcomes,
                abandons: task_abandons,
            }));
            finish_early_terminal(&mut terminal, None, error, clock).await;
            error
        });
        tokio::task::yield_now().await;
        cancellation.cancel();

        assert_eq!(join.await.unwrap(), ForwardingError::Cancelled);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Cancelled]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cancelled_response_driver_join_maps_to_cancelled() {
        assert_cancelled_driver_join_terminal().await;
    }

    #[tokio::test]
    async fn early_terminal_completion_is_bounded_and_preserved_on_timeout() {
        let clock = TestClock::running();
        clock.expire_sleeps();
        let finishes = Arc::new(AtomicUsize::new(0));
        let abandons = Arc::new(AtomicUsize::new(0));
        let mut terminal = Some(ForwardingTerminalOwner::new(PendingTerminal {
            finishes: Arc::clone(&finishes),
            abandons: Arc::clone(&abandons),
        }));

        finish_early_terminal(
            &mut terminal,
            None,
            ForwardingError::Timeout {
                cause: crate::HttpTerminalCause::RequestTimeout,
                deadline_millis: None,
            },
            clock,
        )
        .await;

        assert!(terminal.is_none());
        assert_eq!(finishes.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn early_terminal_finish_error_preserves_abandonment() {
        let finishes = Arc::new(AtomicUsize::new(0));
        let abandons = Arc::new(AtomicUsize::new(0));
        let mut terminal = Some(ForwardingTerminalOwner::new(ErrorTerminal {
            finishes: Arc::clone(&finishes),
            abandons: Arc::clone(&abandons),
        }));

        finish_early_terminal(
            &mut terminal,
            None,
            ForwardingError::Http,
            TestClock::running(),
        )
        .await;

        assert!(terminal.is_none());
        assert_eq!(finishes.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nested_early_terminal_cleanup_observes_the_local_response_exactly_once() {
        let responses = Arc::new(Mutex::new(Vec::new()));
        let observation = SharedForwardingObservation::new(Box::new(LocalResponseObservation {
            responses: Arc::clone(&responses),
            response_heads: None,
        }));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let mut terminal = Some(ForwardingTerminalOwner::new(RecordingTerminal {
            outcomes: Arc::clone(&outcomes),
            abandons: Arc::clone(&abandons),
        }));

        finish_early_terminal(
            &mut terminal,
            Some(&observation),
            ForwardingError::Network,
            TestClock::running(),
        )
        .await;
        // The outer execute layer reaches the same cleanup path after the
        // connected layer has transferred and consumed terminal ownership.
        finish_early_terminal(
            &mut terminal,
            Some(&observation),
            ForwardingError::Network,
            TestClock::running(),
        )
        .await;

        assert_eq!(
            *responses.lock().unwrap(),
            [ForwardingLocalResponse::new(502, "upstream failed\n")]
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn connect_stage_reports_its_exact_timeout() {
        let clock = TestClock::running();
        let clock_trait: Arc<dyn Clock> = clock.clone();
        let cancellation = ForwardingCancellation::new();
        let polls = Arc::new(AtomicUsize::new(0));
        let pending_polls = Arc::clone(&polls);
        let deadline = clock.monotonic_millis().saturating_add(10);

        let result = with_deadline(
            &cancellation,
            clock_trait,
            deadline,
            crate::HttpTerminalCause::ConnectTimeout,
            async move {
                std::future::poll_fn::<Result<(), ForwardingError>, _>(move |_context| {
                    pending_polls.fetch_add(1, Ordering::SeqCst);
                    Poll::Pending
                })
                .await
            },
        )
        .await;

        assert_eq!(
            result,
            Err(ForwardingError::Timeout {
                cause: crate::HttpTerminalCause::ConnectTimeout,
                deadline_millis: Some(deadline),
            })
        );
        assert!(polls.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn connect_timeout_starts_immediately_before_connect() {
        let clock = TestClock::running();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let deadline = clock.monotonic_millis().saturating_add(10);
        let cancellation = ForwardingCancellation::new();
        let result = with_deadline(
            &cancellation,
            clock,
            deadline,
            crate::HttpTerminalCause::ConnectTimeout,
            std::future::ready(Ok::<_, ForwardingError>(())),
        )
        .await;

        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn response_preparation_deadline_observes_only_the_local_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = ManualClock::running();
        let network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            SnapshotIdentity::new(),
            None,
            &network,
        )
        .await;
        let executor = Arc::new(executor(network, &fixture));
        let response_heads = Arc::new(AtomicUsize::new(0));
        let local_responses = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(LocalResponseObservation {
            responses: Arc::clone(&local_responses),
            response_heads: Some(Arc::clone(&response_heads)),
        });
        let server_clock = Arc::clone(&clock);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            server_clock.set(10_000);
            stream.shutdown().await.unwrap();
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;

        assert!(matches!(
            expect_error(&result),
            ForwardingError::Timeout {
                cause: crate::HttpTerminalCause::RequestTimeout,
                ..
            }
        ));
        server.await.unwrap();
        assert_eq!(response_heads.load(Ordering::SeqCst), 0);
        assert_eq!(
            *local_responses.lock().unwrap(),
            [ForwardingLocalResponse::new(504, "request timed out\n")]
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn response_head_timeout_aborts_and_joins_the_driver() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange_with_protocol(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            StageTimeouts::new(1_000, 20, 1_000, 1_000).unwrap(),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = read_http_request_head(&mut stream).await;
            assert!(
                String::from_utf8(head)
                    .unwrap()
                    .starts_with("GET /resource HTTP/1.1\r\n")
            );
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).await.unwrap();
        });

        let result = executor.execute(fixture.exchange, target, resources).await;
        assert!(matches!(
            expect_error(&result),
            ForwardingError::Timeout {
                cause: crate::HttpTerminalCause::ResponseHeadTimeout,
                ..
            }
        ));
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn http2_undeclared_trailers_fail_under_deny_policy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::new(
            Box::pin(UndeclaredTrailerSource),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let accepted = Arc::new(AtomicUsize::new(0));
        let server_accepted = Arc::clone(&accepted);
        let invoked = Arc::new(AtomicUsize::new(0));
        let service_invoked = Arc::clone(&invoked);
        let body_failures = Arc::new(AtomicUsize::new(0));
        let service_body_failures = Arc::clone(&body_failures);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            server_accepted.fetch_add(1, Ordering::SeqCst);
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                service_invoked.fetch_add(1, Ordering::SeqCst);
                let body_failures = Arc::clone(&service_body_failures);
                async move {
                    if request.body_mut().collect().await.is_err() {
                        body_failures.fetch_add(1, Ordering::SeqCst);
                        return Err(std::io::Error::other("request body failed"));
                    }
                    Ok::<_, std::io::Error>(http::Response::new(TestBody::empty()))
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let completions = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(CompletionObservation {
            completions: Arc::clone(&completions),
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::RequestBodyTooLarge);
        server.await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        let invoked = invoked.load(Ordering::SeqCst);
        assert!(invoked <= 1);
        assert_eq!(body_failures.load(Ordering::SeqCst), invoked);
        assert_eq!(completions.load(Ordering::SeqCst), 1);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn http1_hidden_trailers_fail_before_request_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::new(
            Box::pin(UndeclaredTrailerSource),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
        });
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let completions = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(CompletionObservation {
            completions: Arc::clone(&completions),
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::RequestBodyTooLarge);
        server.await.unwrap();
        assert_eq!(completions.load(Ordering::SeqCst), 1);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn http1_allowed_trailers_fail_when_transport_cannot_preserve_them() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::new(
            Box::pin(UndeclaredTrailerSource),
            BodyBounds::new(1024, 1024, 1024, 1, 7, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let fixture = exchange_with_options_and_trailer_policy(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Vec::new(),
            Some(body),
            TrailerPolicy::Allow,
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
        });
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let completions = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(CompletionObservation {
            completions: Arc::clone(&completions),
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::Http);
        server.await.unwrap();
        assert_eq!(completions.load(Ordering::SeqCst), 1);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn ordinary_request_body_preserves_limit_and_deadline_classification() {
        for (body_error, expected) in [
            (
                RuntimeError::LimitExceeded,
                ForwardingError::RequestBodyTooLarge,
            ),
            (
                RuntimeError::DeadlineExceeded,
                ForwardingError::Timeout {
                    cause: crate::HttpTerminalCause::RequestTimeout,
                    deadline_millis: None,
                },
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let clock = TestClock::running();
            let body = failing_runtime_body(body_error, None, clock.clone());
            let network = network();
            let fixture = exchange_with_options(
                listener.local_addr().unwrap(),
                None,
                HttpVersion::Http2,
                None,
                clock,
                SnapshotIdentity::new(),
                None,
                HttpProtocol::Http1,
                Route::direct_origin(),
                TransportSecurity::Cleartext,
                StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
                Vec::new(),
                Some(body),
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let resources = resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::clone(&outcomes),
                Arc::new(AtomicUsize::new(0)),
            );
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut remainder = Vec::new();
                stream.read_to_end(&mut remainder).await.unwrap();
            });

            let result = executor
                .execute(fixture.exchange, fixture.target, resources)
                .await;
            assert_eq!(expect_error(&result), expected);
            server.await.unwrap();
            assert_eq!(
                *outcomes.lock().unwrap(),
                [ForwardingTerminalOutcome::Failed]
            );
        }
    }

    #[tokio::test]
    async fn oversized_declared_request_body_is_rejected_before_origin_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http11,
            Some(BodyFraming::ContentLength(1_025)),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let local_responses = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(LocalResponseObservation {
            responses: Arc::clone(&local_responses),
            response_heads: None,
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;

        assert_eq!(expect_error(&result), ForwardingError::RequestBodyTooLarge);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "oversized declared request reached the origin connector"
        );
        assert_eq!(
            *local_responses.lock().unwrap(),
            [ForwardingLocalResponse::new(413, "request failed\n")]
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn chunked_request_body_overage_is_typed_as_payload_too_large() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::from_chunks(
            vec![vec![b'x'; 1_025]],
            BodyBounds::new(1_024, 1_024, 1_024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4_096).unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http11,
            Some(BodyFraming::Chunked),
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let origin_connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&origin_connections);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
        });
        let local_responses = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(LocalResponseObservation {
            responses: Arc::clone(&local_responses),
            response_heads: None,
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;

        assert_eq!(expect_error(&result), ForwardingError::RequestBodyTooLarge);
        server.await.unwrap();
        assert_eq!(origin_connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            *local_responses.lock().unwrap(),
            [ForwardingLocalResponse::new(413, "request failed\n")]
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn early_response_retains_late_request_body_limit_classification() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let (release, gated) = tokio::sync::oneshot::channel();
        let body = failing_runtime_body(RuntimeError::LimitExceeded, Some(gated), clock.clone());
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_http_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let mut remainder = Vec::new();
            stream.read_to_end(&mut remainder).await.unwrap();
        });
        let outcome = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        let (_, mut response) = outcome.into_parts().expect("expected ordinary response");
        release.send(()).unwrap();
        assert!(
            std::future::poll_fn(|context| response.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::future::poll_fn(|context| response.poll_trailers(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        server.await.unwrap();
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn h2_complete_response_ignores_late_request_body_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let (release, gated) = tokio::sync::oneshot::channel();
        let body = failing_runtime_body(RuntimeError::LimitExceeded, Some(gated), clock.clone());
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let local_responses = Arc::new(Mutex::new(Vec::new()));
        let response_heads = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(LocalResponseObservation {
            responses: Arc::clone(&local_responses),
            response_heads: Some(Arc::clone(&response_heads)),
        });
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(|request: Request<Incoming>| async move {
                tokio::spawn(async move {
                    let _ = request.into_body().collect().await;
                });
                Ok::<_, std::convert::Infallible>(http::Response::new(TestBody::empty()))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let outcome = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        let (_, mut response) = outcome.into_parts().expect("expected ordinary response");
        assert!(
            std::future::poll_fn(|context| response.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        std::future::poll_fn(|context| response.poll_end_metadata(context))
            .await
            .unwrap();
        release.send(()).unwrap();
        assert_eq!(
            std::future::poll_fn(|context| response.poll_trailers(context)).await,
            Ok(None)
        );
        server.await.unwrap();
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(response_heads.load(Ordering::SeqCst), 1);
        assert!(
            local_responses.lock().unwrap().is_empty(),
            "a request-body overage after response publication fabricated a local 413"
        );
    }

    #[tokio::test]
    async fn http2_valid_empty_request_emits_request_complete_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange_with_protocol(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            &network,
        )
        .await;
        let executor = Arc::new(executor(network, &fixture));
        let service_calls = Arc::new(AtomicUsize::new(0));
        let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_h2_capture(
            listener,
            Arc::clone(&service_calls),
            captured_tx,
        ));
        let completions = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(CompletionObservation {
            completions: Arc::clone(&completions),
        });

        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        captured_rx.await.unwrap();
        server.await.unwrap();
        assert_eq!(service_calls.load(Ordering::SeqCst), 1);
        assert_eq!(completions.load(Ordering::SeqCst), 1);
    }

    struct RetainStreamHook {
        fence: Mutex<Option<Box<dyn crate::PublicationFence>>>,
        head_credentials: Mutex<Option<crate::StreamHeadCredentials>>,
        calls: Arc<AtomicUsize>,
        release_second: Option<Arc<tokio::sync::Notify>>,
    }

    impl crate::StreamRequestHook for RetainStreamHook {
        fn process<'a>(
            &'a self,
            _control: crate::StreamRequestMessageControl<'a>,
            _message: crate::StreamRequestMessage<'a>,
        ) -> BoxFuture<'a, crate::StreamRequestDecision> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let fence = self
                .fence
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let head_credentials = self
                .head_credentials
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            Box::pin(async move {
                if call == 2
                    && let Some(release) = self.release_second.as_ref()
                {
                    release.notified().await;
                }
                crate::StreamRequestDecision::Continue(crate::StreamRequestContinuation::new(
                    crate::StreamMessageContent::Retain,
                    fence,
                    head_credentials,
                ))
            })
        }
    }

    struct SyntheticStreamHook(Mutex<Option<crate::HttpUnitSyntheticResponse>>);

    impl crate::StreamRequestHook for SyntheticStreamHook {
        fn process<'a>(
            &'a self,
            _control: crate::StreamRequestMessageControl<'a>,
            _message: crate::StreamRequestMessage<'a>,
        ) -> BoxFuture<'a, crate::StreamRequestDecision> {
            let response = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .expect("the hook synthesizes only message zero");
            Box::pin(std::future::ready(
                crate::StreamRequestDecision::Synthesize(response),
            ))
        }
    }

    struct EnvelopeTrailerSource {
        chunks: VecDeque<Vec<u8>>,
    }

    impl BodySource for EnvelopeTrailerSource {
        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            match self.chunks.pop_front() {
                Some(chunk) => Poll::Ready(budget.copy_chunk(&chunk).map(BodySourceEvent::Chunk)),
                None => Poll::Ready(Ok(BodySourceEvent::End)),
            }
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            let mut copy = match budget.begin_trailer_copy(1, 12) {
                Ok(copy) => copy,
                Err(error) => return Poll::Ready(Err(error)),
            };
            if let Err(error) = copy
                .start_field("x-stream", 4)
                .and_then(|()| copy.push_value_fragment(b"done"))
                .and_then(|()| copy.finish_field())
            {
                return Poll::Ready(Err(error));
            }
            copy.poll_finish(context).map(|result| result.map(Some))
        }
    }

    #[tokio::test]
    async fn held_head_rebinding_removes_only_named_credentials_and_preserves_authority() {
        let network = network();
        let identity = SnapshotIdentity::new();
        let reference = CredentialRef::new(
            identity.clone(),
            StableId::new("processor-output").unwrap(),
            1,
        )
        .unwrap();
        let fixture = exchange(
            "127.0.0.1:12345".parse().unwrap(),
            TestClock::running(),
            identity.clone(),
            Some(&reference),
            &network,
        )
        .await;
        let original = fixture.exchange.plan_arc();
        assert!(
            crate::StreamHeadCredentials::new(
                original.clone(),
                &[reference.clone(), reference.clone()]
            )
            .is_err()
        );
        let unknown = CredentialRef::new(identity, StableId::new("unrelated").unwrap(), 1).unwrap();
        assert!(crate::StreamHeadCredentials::new(original.clone(), &[unknown]).is_err());
        assert!(
            crate::StreamHeadCredentials::new(original.clone(), &[])
                .unwrap()
                .bind(None)
                .is_err()
        );
        let derived =
            crate::StreamHeadCredentials::new(original.clone(), std::slice::from_ref(&reference))
                .unwrap();
        assert_eq!(derived.plan().credential_mutations(), []);
        assert_eq!(derived.plan().request_binding(), original.request_binding());
        let derived_plan = derived.plan();
        let bound = derived.bind(None).unwrap();
        assert!(bound.into_bound_parts(&derived_plan).is_err());
        let (plan, credentials) =
            crate::StreamHeadCredentials::new(original.clone(), std::slice::from_ref(&reference))
                .unwrap()
                .bind(None)
                .unwrap()
                .into_bound_parts(&original)
                .unwrap();
        assert_eq!(plan.credential_mutations(), []);
        assert!(credentials.is_none());
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            original.clone(),
            reference,
            b"independent-secret".to_vec(),
            calls.clone(),
        );
        let (plan, credentials) = crate::StreamHeadCredentials::new(original.clone(), &[])
            .unwrap()
            .bind(Some(credentials))
            .unwrap()
            .into_bound_parts(&original)
            .unwrap();
        let mut headers = HeaderMap::new();
        credentials
            .unwrap()
            .publish(&plan, &ForwardingCancellation::new(), &mut headers)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            headers
                .values()
                .any(|value| value == "Bearer independent-secret")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn selected_h2_request_stream_handles_every_byte_split_and_publishes_exact_envelope() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("stream-token").unwrap(), 1)
                .unwrap();
        let envelope = [0, 0, 0, 0, 7, b's', b'c', b'r', b'e', b'e', b'n', b'd'];
        let mut wire = envelope.to_vec();
        wire.extend_from_slice(&envelope);
        let body = RuntimeBody::new(
            Box::pin(EnvelopeTrailerSource {
                chunks: wire.iter().copied().map(|byte| vec![byte]).collect(),
            }),
            BodyBounds::new(1024, 1024, 1024, 1, 12, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let headers = vec![
            HeaderField::new(
                AccessHeaderName::new("content-length").unwrap(),
                http_access_types::HeaderValue::new(b"24".to_vec()).unwrap(),
            ),
            HeaderField::new(
                AccessHeaderName::new("grpc-encoding").unwrap(),
                http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
            ),
        ];
        let fixture = exchange_with_options_and_trailer_policy(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock,
            identity,
            Some(&reference),
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            headers.clone(),
            Vec::new(),
            Some(body),
            TrailerPolicy::Allow,
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let (captured, captured_rx) = oneshot::channel();
        let captured = Arc::new(Mutex::new(Some(captured)));
        let server_capture = Arc::clone(&captured);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let capture = server_capture
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                async move {
                    if let Some(capture) = capture {
                        tokio::spawn(async move {
                            let content_length = request
                                .headers()
                                .get(http::header::CONTENT_LENGTH)
                                .map(|value| value.as_bytes().to_vec());
                            let authorization = request
                                .headers()
                                .get(http::header::AUTHORIZATION)
                                .map(|value| value.as_bytes().to_vec());
                            let collected = request.into_body().collect().await.unwrap();
                            let trailer = collected
                                .trailers()
                                .and_then(|trailers| trailers.get("x-stream"))
                                .map(|value| value.as_bytes().to_vec());
                            let bytes = collected.to_bytes().to_vec();
                            let _ = capture.send((bytes, trailer, content_length, authorization));
                        });
                    }
                    Ok::<_, std::convert::Infallible>(http::Response::new(TestBody::empty()))
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let fence_outcomes = Arc::new(Mutex::new(Vec::new()));
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(1024),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let credential_calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"stream-secret".to_vec(),
            Arc::clone(&credential_calls),
        );
        let release_second = Arc::new(tokio::sync::Notify::new());
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(Some(Box::new(RecordingFence(Arc::clone(&fence_outcomes))))),
                head_credentials: Mutex::new(Some(
                    crate::StreamHeadCredentials::new(fixture.exchange.plan_arc(), &[])
                        .unwrap()
                        .bind(Some(credentials))
                        .unwrap(),
                )),
                calls: Arc::clone(&calls),
                release_second: Some(Arc::clone(&release_second)),
            }),
            crate::StreamRequestAdmission::new(1, 16 * 1024).unwrap(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );

        let execution = tokio::spawn(async move {
            executor
                .execute_with_request_stream_processing(
                    fixture.exchange,
                    fixture.target,
                    resources,
                    None,
                    processing,
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the relay must begin screening the second message");
        let outcome = tokio::time::timeout(Duration::from_secs(1), execution)
            .await
            .expect("the upstream response head must not wait for the held second message")
            .unwrap()
            .unwrap();
        let ForwardingExecutionOutcome::Response(response) = outcome else {
            panic!("retain must forward upstream");
        };
        assert_eq!(
            *fence_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted],
            "credential-bearing message-zero finalization crosses with the request head"
        );
        release_second.notify_one();
        assert_eq!(
            captured_rx.await.unwrap(),
            (
                wire,
                Some(b"done".to_vec()),
                None,
                Some(b"Bearer stream-secret".to_vec())
            )
        );
        finish_empty_response(response).await;
        server.await.unwrap();
        assert_eq!(
            *fence_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(credential_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn credential_bearing_head_crosses_fence_before_blocked_envelope() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("stream-token").unwrap(), 1)
                .unwrap();
        let envelope = [0, 0, 0, 0, 5, b'f', b'i', b'r', b's', b't'];
        let body = RuntimeBody::from_chunks(
            vec![envelope.to_vec()],
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let fixture = exchange_with_options_and_trailer_policy(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock,
            identity,
            Some(&reference),
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            headers.clone(),
            Vec::new(),
            Some(body),
            TrailerPolicy::Deny,
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let (head_tx, head_rx) = oneshot::channel();
        let head_tx = Arc::new(Mutex::new(Some(head_tx)));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let head_tx = head_tx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                async move {
                    if let Some(head_tx) = head_tx {
                        let authorization = request
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .map(|value| value.as_bytes().to_vec());
                        let _ = head_tx.send(authorization);
                    }
                    drop(request);
                    Ok::<_, std::convert::Infallible>(http::Response::new(TestBody::empty()))
                }
            });
            let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            builder.initial_stream_window_size(0);
            let _ = builder
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(1024),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let fence_outcomes = Arc::new(Mutex::new(Vec::new()));
        let credential_calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"stream-secret".to_vec(),
            Arc::clone(&credential_calls),
        );
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(Some(Box::new(RecordingFence(Arc::clone(&fence_outcomes))))),
                head_credentials: Mutex::new(Some(
                    crate::StreamHeadCredentials::new(fixture.exchange.plan_arc(), &[])
                        .unwrap()
                        .bind(Some(credentials))
                        .unwrap(),
                )),
                calls: Arc::new(AtomicUsize::new(0)),
                release_second: None,
            }),
            crate::StreamRequestAdmission::new(1, 16 * 1024).unwrap(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let cancellation = fixture.cancellation.clone();
        let resources = resources(
            fixture.exchange.plan(),
            cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let execution = tokio::spawn(async move {
            executor
                .execute_with_request_stream_processing(
                    fixture.exchange,
                    fixture.target,
                    resources,
                    None,
                    processing,
                )
                .await
        });

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), head_rx)
                .await
                .expect("origin observes the held head")
                .unwrap(),
            Some(b"Bearer stream-secret".to_vec())
        );
        assert_eq!(
            *fence_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted],
            "HEAD visibility commits the credential-producing operation before DATA"
        );
        cancellation.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), execution).await;
        server.abort();
        let _ = server.await;
        assert_eq!(credential_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *fence_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn selected_h2_request_stream_honors_small_upstream_window_backpressure() {
        const PEER_WINDOW: u32 = 1_024;
        const PAYLOAD_LEN: usize = 128 * 1_024;

        fn envelope(payload: &[u8]) -> Vec<u8> {
            let mut message = Vec::with_capacity(payload.len() + 5);
            message.push(0);
            message.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
            message.extend_from_slice(payload);
            message
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let first = envelope(&vec![b'a'; PAYLOAD_LEN]);
        let second = envelope(b"second");
        let first_len = first.len();
        let mut expected = first.clone();
        expected.extend_from_slice(&second);
        let wire_bound = u64::try_from(expected.len()).unwrap();
        let chunk_bound = u64::try_from(first.len()).unwrap();
        let body = RuntimeBody::from_chunks(
            vec![first, second],
            BodyBounds::new(wire_bound, wire_bound, chunk_bound, 0, 0, 5_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(wire_bound * 2).unwrap(),
            10_000,
        )
        .unwrap();
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http2,
            HttpMethod::new("POST").unwrap(),
            origin(listener.local_addr().unwrap()),
            headers.clone(),
            BodyMetadata::new(BodyFraming::Http2Stream),
            None,
        )
        .unwrap();
        let request = RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
            PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
            BodyRepresentation::PreservedContentCoded,
            body,
            10_000,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let fixture = exchange_for_request_with_limits(
            request,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
            Vec::new(),
            TrailerPolicy::Deny,
            BodyLimits::new(wire_bound, wire_bound, 1, 1, chunk_bound, 4, 256).unwrap(),
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);

        let (head_seen, head_seen_rx) = tokio::sync::oneshot::channel();
        let head_seen = Arc::new(Mutex::new(Some(head_seen)));
        let release_body = Arc::new(tokio::sync::Notify::new());
        let (captured, captured_rx) = tokio::sync::oneshot::channel();
        let captured = Arc::new(Mutex::new(Some(captured)));
        let server_head_seen = Arc::clone(&head_seen);
        let server_release_body = Arc::clone(&release_body);
        let server_captured = Arc::clone(&captured);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let head_seen = server_head_seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                let captured = server_captured
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                let release_body = Arc::clone(&server_release_body);
                async move {
                    if let Some(head_seen) = head_seen {
                        let _ = head_seen.send(());
                    }
                    release_body.notified().await;
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    if let Some(captured) = captured {
                        let _ = captured.send(bytes.to_vec());
                    }
                    Ok::<_, std::convert::Infallible>(http::Response::new(TestBody::empty()))
                }
            });
            let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            builder.initial_stream_window_size(PEER_WINDOW);
            let _ = builder
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });

        let limits = crate::StreamRequestLimits::new(first_len, PAYLOAD_LEN, PAYLOAD_LEN).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(PAYLOAD_LEN),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let processing = crate::StreamRequestProcessing::new(
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap(),
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(None),
                head_credentials: Mutex::new(None),
                calls: Arc::clone(&calls),
                release_second: None,
            }),
            crate::StreamRequestAdmission::new(1, 16 * 1024 * 1024).unwrap(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let execution = tokio::spawn(async move {
            executor
                .execute_with_request_stream_processing(
                    fixture.exchange,
                    fixture.target,
                    resources,
                    None,
                    processing,
                )
                .await
        });

        head_seen_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first message must reach the request processor");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), async {
                while calls.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_err(),
            "the second message bypassed upstream HTTP/2 flow-control backpressure"
        );

        release_body.notify_one();
        assert_eq!(captured_rx.await.unwrap(), expected);
        let outcome = tokio::time::timeout(Duration::from_secs(1), execution)
            .await
            .expect("request publication must resume after upstream window release")
            .unwrap()
            .unwrap();
        let ForwardingExecutionOutcome::Response(response) = outcome else {
            panic!("retain must forward upstream");
        };
        finish_empty_response(response).await;
        server.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn selected_h2_reset_after_data_releases_queued_terminal_and_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let envelope = vec![0, 0, 0, 0, 7, b's', b'c', b'r', b'e', b'e', b'n', b'd'];
        let body = RuntimeBody::from_chunks(
            vec![envelope.clone()],
            BodyBounds::new(1024, 1024, 1024, 0, 0, 5_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
            headers.clone(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let expected_envelope = envelope.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, mut response) = connection.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let data = body.data().await.unwrap().unwrap();
            assert_eq!(data, expected_envelope);
            body.flow_control().release_capacity(data.len()).unwrap();
            response.send_reset(h2::Reason::CANCEL);
            let _ = tokio::time::timeout(Duration::from_millis(250), connection.accept()).await;
        });
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(1024),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let max_active_bytes = 16 * 1024;
        let admission = crate::StreamRequestAdmission::new(1, max_active_bytes).unwrap();
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(None),
                head_credentials: Mutex::new(None),
                calls: Arc::new(AtomicUsize::new(0)),
                release_second: None,
            }),
            admission.clone(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            executor.execute_with_request_stream_processing(
                fixture.exchange,
                fixture.target,
                resources,
                None,
                processing,
            ),
        )
        .await
        .expect("the reset must terminate request publication");
        assert!(result.is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            while admission.available_permits() != (1, max_active_bytes) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("request relay admission must be released after reset");
        server.await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn selected_h2_origin_close_mid_data_releases_transport_lease_and_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let payload_len = 450;
        let mut message = Vec::with_capacity(payload_len + 5);
        message.push(0);
        message.extend_from_slice(&u32::try_from(payload_len).unwrap().to_be_bytes());
        message.resize(payload_len + 5, b'x');
        let mut wire = message.clone();
        wire.extend_from_slice(&message);
        let wire_len = wire.len();
        let wire_bound = u64::try_from(wire_len).unwrap();
        let body = RuntimeBody::from_chunks(
            vec![wire],
            BodyBounds::new(wire_bound, wire_bound, wire_bound, 0, 0, 5_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(wire_bound * 2).unwrap(),
            10_000,
        )
        .unwrap();
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
            headers.clone(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, response) = connection.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let data = body.data().await.unwrap().unwrap();
            assert_eq!(data, message);
            assert!(
                !body.is_end_stream(),
                "the close must occur mid-DATA stream"
            );
            drop((body, response, connection));
        });
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(payload_len),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let max_active_bytes = 16 * 1024 * 1024;
        let admission = crate::StreamRequestAdmission::new(1, max_active_bytes).unwrap();
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(None),
                head_credentials: Mutex::new(None),
                calls: Arc::new(AtomicUsize::new(0)),
                release_second: None,
            }),
            admission.clone(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            executor.execute_with_request_stream_processing(
                fixture.exchange,
                fixture.target,
                resources,
                None,
                processing,
            ),
        )
        .await
        .expect("the origin close must terminate request publication");
        assert!(result.is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            while admission.available_permits() != (1, max_active_bytes) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("request relay admission must be released after origin close");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn selected_empty_h2_request_publishes_exact_end_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            Some(BodyFraming::Http2Stream),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            headers.clone(),
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let service_calls = Arc::new(AtomicUsize::new(0));
        let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_h2_capture(
            listener,
            Arc::clone(&service_calls),
            captured_tx,
        ));
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(1024),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(None),
                head_credentials: Mutex::new(None),
                calls: Arc::clone(&calls),
                release_second: None,
            }),
            crate::StreamRequestAdmission::new(1, 16 * 1024).unwrap(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );

        let outcome = executor
            .execute_with_request_stream_processing(
                fixture.exchange,
                fixture.target,
                resources,
                None,
                processing,
            )
            .await
            .unwrap();
        let ForwardingExecutionOutcome::Response(response) = outcome else {
            panic!("empty publish must forward upstream");
        };
        captured_rx.await.unwrap();
        finish_empty_response(response).await;
        server.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(service_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn selected_h2_message_zero_synthesizes_without_upstream_request_head() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let clock = TestClock::running();
        let origin = origin(listener.local_addr().unwrap());
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http2,
            HttpMethod::new("POST").unwrap(),
            origin,
            headers.clone(),
            BodyMetadata::new(BodyFraming::Http2Stream),
            None,
        )
        .unwrap();
        let envelope = [
            0, 0, 0, 0, 9, b's', b'e', b'n', b's', b'i', b't', b'i', b'v', b'e',
        ];
        let request_body = RuntimeBody::from_chunks(
            vec![envelope.to_vec()],
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let request = RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
            PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
            BodyRepresentation::PreservedContentCoded,
            request_body,
            10_000,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let response_bounds = BodyBounds::new(64, 64, 64, 0, 0, 1_000).unwrap();
        let response_policy = request
            .local_response_policy(response_bounds, 8, 4096)
            .unwrap();
        let response_body = RuntimeBody::from_chunks(
            vec![b"screened".to_vec()],
            response_bounds,
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            1_000,
        )
        .unwrap();
        let synthetic = crate::HttpUnitSyntheticResponse::new(
            crate::RuntimeResponse::new(403, Vec::new(), response_body, response_policy).unwrap(),
            crate::HttpUnitConnectionDisposition::KeepAlive,
        );
        let fixture = exchange_for_request(
            request,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            TrailerPolicy::Deny,
            None,
            &network,
        )
        .await;
        let executor = Arc::new(executor(network, &fixture));
        let service_calls = Arc::new(AtomicUsize::new(0));
        let (captured_tx, _captured_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_h2_capture(
            listener,
            Arc::clone(&service_calls),
            captured_tx,
        ));
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(1024),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(SyntheticStreamHook(Mutex::new(Some(synthetic)))),
            crate::StreamRequestAdmission::new(1, 16 * 1024).unwrap(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        )
        .with_observation(DeliveryRecordingObservation {
            events: Arc::clone(&events),
        });
        let forwarding = crate::StandaloneForwarding::new(
            executor,
            fixture.exchange,
            fixture.target,
            resources,
            (),
            None,
            None,
        )
        .unwrap()
        .with_optional_request_stream_processing(Some(processing))
        .unwrap();
        let (
            executor,
            exchange,
            target,
            resources,
            sidecar,
            upgrade_admission,
            upgrade_capture,
            health_permit,
            processing,
            response_processing,
        ) = forwarding.into_parts();
        drop((
            sidecar,
            upgrade_admission,
            upgrade_capture,
            response_processing,
        ));

        let Some(crate::StreamRequestAttachment::Active(processing)) = processing else {
            panic!("the public attachment retains the processor");
        };
        let outcome = executor
            .execute_with_request_stream_processing(
                exchange,
                target,
                resources,
                health_permit,
                processing,
            )
            .await
            .unwrap();
        let ForwardingExecutionOutcome::Synthetic {
            response,
            mut terminal,
            observation,
        } = outcome
        else {
            panic!("message zero must synthesize locally");
        };
        assert_eq!(response.response().status(), 403);
        assert_eq!(*events.lock().unwrap(), ["local:403"]);
        let finish = terminal
            .begin_finish(ForwardingTerminalOutcome::Completed)
            .unwrap();
        finish.await.unwrap();
        terminal.complete();
        observation
            .expect("configured forwarding observation is retained")
            .delivery_complete(crate::ForwardingDeliveryOutcome::Delivered);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(service_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *events.lock().unwrap(),
            ["local:403", "delivery:Delivered:Local"]
        );
        server.abort();
    }

    #[tokio::test]
    async fn selected_request_stream_rejects_an_h1_origin_at_attachment() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let headers = vec![HeaderField::new(
            AccessHeaderName::new("grpc-encoding").unwrap(),
            http_access_types::HeaderValue::new(b"identity".to_vec()).unwrap(),
        )];
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http11,
            Some(BodyFraming::Chunked),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            headers.clone(),
            None,
            &network,
        )
        .await;
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let forwarding = crate::StandaloneForwarding::new(
            Arc::new(executor(network, &fixture)),
            fixture.exchange,
            fixture.target,
            resources,
            (),
            None,
            None,
        )
        .unwrap();
        let framing =
            crate::StreamRequestFraming::from_headers(crate::StreamFramingProfile::Grpc, &headers)
                .unwrap();
        let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
        let binding = crate::StreamRequestBinding::new(
            crate::StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(1024),
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamRequestFailureAction::Error,
                on_empty: crate::StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let processing = crate::StreamRequestProcessing::new(
            framing,
            limits,
            binding,
            Arc::new(RetainStreamHook {
                fence: Mutex::new(None),
                head_credentials: Mutex::new(None),
                calls: Arc::new(AtomicUsize::new(0)),
                release_second: None,
            }),
            crate::StreamRequestAdmission::new(1, 16 * 1024).unwrap(),
            crate::StreamRequestSequence::after_head(0).unwrap(),
            None,
        );

        assert_eq!(
            forwarding
                .with_optional_request_stream_processing(Some(processing))
                .map(|_| ()),
            Err(RuntimeError::BindingMismatch)
        );
    }

    #[tokio::test]
    async fn http1_content_length_emits_request_complete_once_at_exact_exhaustion() {
        for (length, chunks) in [(0, Vec::new()), (4, vec![b"body".to_vec()])] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let clock = TestClock::running();
            let body = RuntimeBody::from_chunks(
                chunks,
                BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
                clock.clone(),
                crate::test_body_budget(4096).unwrap(),
                10_000,
            )
            .unwrap();
            let network = network();
            let fixture = exchange_with_options(
                listener.local_addr().unwrap(),
                None,
                HttpVersion::Http11,
                Some(BodyFraming::ContentLength(length)),
                clock,
                SnapshotIdentity::new(),
                None,
                HttpProtocol::Http1,
                Route::direct_origin(),
                TransportSecurity::Cleartext,
                StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
                Vec::new(),
                Some(body),
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let head = String::from_utf8(read_http_request_head(&mut stream).await).unwrap();
                assert!(
                    head.to_ascii_lowercase()
                        .contains(&format!("content-length: {length}\r\n"))
                );
                let mut body = vec![0_u8; usize::try_from(length).unwrap()];
                stream.read_exact(&mut body).await.unwrap();
                let expected: &[u8] = if length == 0 { b"" } else { b"body" };
                assert_eq!(body, expected);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            });
            let completions = Arc::new(AtomicUsize::new(0));
            let resources = resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(AtomicUsize::new(0)),
            )
            .with_observation(CompletionObservation {
                completions: Arc::clone(&completions),
            });

            finish_empty_response(
                executor
                    .execute(fixture.exchange, fixture.target, resources)
                    .await
                    .unwrap(),
            )
            .await;
            server.await.unwrap();
            assert_eq!(completions.load(Ordering::SeqCst), 1, "length {length}");
        }
    }

    #[tokio::test]
    async fn http1_chunked_request_completes_without_transport_trailer_polling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::from_chunks(
            vec![b"body".to_vec()],
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = String::from_utf8(read_http_request_head(&mut stream).await).unwrap();
            assert!(
                head.to_ascii_lowercase()
                    .contains("transfer-encoding: chunked\r\n")
            );
            assert_eq!(
                read_chunked_request_body(&mut stream).await,
                b"4\r\nbody\r\n0\r\n\r\n"
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let completions = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_observation(CompletionObservation {
            completions: Arc::clone(&completions),
        });

        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        server.await.unwrap();
        assert_eq!(completions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn http2_content_length_translates_to_canonical_http1_chunked() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::from_chunks(
            vec![b"body".to_vec()],
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap();
        let content_length = HeaderField::new(
            http_access_types::HeaderName::new("content-length".to_owned()).unwrap(),
            http_access_types::HeaderValue::new(b"4".to_vec()).unwrap(),
        );
        let network = network();
        let fixture = exchange_with_options(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http2,
            None,
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            vec![content_length],
            Some(body),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = String::from_utf8(read_http_request_head(&mut stream).await).unwrap();
            let lower = head.to_ascii_lowercase();
            assert!(!lower.contains("content-length:"));
            assert_eq!(lower.matches("transfer-encoding: chunked\r\n").count(), 1);
            assert_eq!(
                read_chunked_request_body(&mut stream).await,
                b"4\r\nbody\r\n0\r\n\r\n"
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );

        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http1_synthesized_chunked_framing_enforces_exact_projection() {
        for overflow in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = network();
            let fixture = exchange_with_options(
                listener.local_addr().unwrap(),
                None,
                HttpVersion::Http2,
                None,
                TestClock::running(),
                SnapshotIdentity::new(),
                None,
                HttpProtocol::Http1,
                Route::direct_origin(),
                TransportSecurity::Cleartext,
                StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
                repeated_headers(MAX_HEADER_HYGIENE_FIELDS - if overflow { 1 } else { 2 }),
                None,
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let resources = resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::clone(&outcomes),
                Arc::new(AtomicUsize::new(0)),
            );
            if overflow {
                let result = executor
                    .execute(fixture.exchange, fixture.target, resources)
                    .await;
                assert_eq!(expect_error(&result), ForwardingError::Limit);
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), listener.accept())
                        .await
                        .is_err()
                );
                assert_eq!(
                    *outcomes.lock().unwrap(),
                    [ForwardingTerminalOutcome::Failed]
                );
            } else {
                let server = tokio::spawn(read_request_and_respond(
                    listener,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                ));
                finish_empty_response(
                    executor
                        .execute(fixture.exchange, fixture.target, resources)
                        .await
                        .unwrap(),
                )
                .await;
                let request = String::from_utf8(server.await.unwrap()).unwrap();
                let head = request.split_once("\r\n\r\n").unwrap().0;
                assert_eq!(
                    head.split("\r\n")
                        .skip(1)
                        .filter(|line| !line.is_empty())
                        .count(),
                    MAX_HEADER_HYGIENE_FIELDS
                );
                assert_eq!(
                    head.to_ascii_lowercase()
                        .lines()
                        .filter(|line| *line == "transfer-encoding: chunked")
                        .count(),
                    1
                );
            }
        }
    }

    #[cfg(feature = "dev-harness")]
    fn assert_topology_capture(
        topology: TestTopology,
        selected: HttpProtocol,
        ingress: HttpVersion,
        captured: &CapturedRequest,
    ) {
        assert_eq!(
            captured.version,
            match selected {
                HttpProtocol::Http1 => Version::HTTP_11,
                HttpProtocol::Http2 => Version::HTTP_2,
            }
        );
        let ordinary_parent = matches!(
            topology,
            TestTopology::HttpParentClear | TestTopology::HttpsParentClear
        );
        let endpoint_route = matches!(
            topology,
            TestTopology::EndpointHttpToHttp
                | TestTopology::EndpointHttpToHttps
                | TestTopology::EndpointHttpsToHttp
                | TestTopology::EndpointHttpsToHttps
        );
        let actual_tls = matches!(
            topology,
            TestTopology::DirectTls
                | TestTopology::EndpointHttpToHttps
                | TestTopology::EndpointHttpsToHttps
                | TestTopology::HttpParentTls
                | TestTopology::HttpsParentTls
        );
        let logical_tls = matches!(
            topology,
            TestTopology::DirectTls
                | TestTopology::EndpointHttpsToHttp
                | TestTopology::EndpointHttpsToHttps
                | TestTopology::HttpParentTls
                | TestTopology::HttpsParentTls
        );
        let logical_authority = if logical_tls {
            "origin.example"
        } else {
            "origin.example:8080"
        };
        let rendered_scheme = if endpoint_route {
            if actual_tls { "https" } else { "http" }
        } else if logical_tls {
            "https"
        } else {
            "http"
        };
        let absolute = format!("{rendered_scheme}://{logical_authority}/canonical?q=1");
        let expected_uri = if selected == HttpProtocol::Http1 && !ordinary_parent {
            "/canonical?q=1"
        } else {
            absolute.as_str()
        };
        assert_eq!(captured.uri, expected_uri);
        if selected == HttpProtocol::Http1 {
            assert_eq!(captured.headers["host"], logical_authority);
            assert_eq!(
                captured
                    .headers
                    .get("transfer-encoding")
                    .map(HeaderValue::as_bytes),
                if ingress == HttpVersion::Http2 {
                    Some(b"chunked".as_slice())
                } else {
                    None
                }
            );
        } else {
            assert!(!captured.headers.contains_key("host"));
        }
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn origin_protocol_translation_matrix() {
        for topology in [
            TestTopology::DirectClear,
            TestTopology::DirectTls,
            TestTopology::HttpParentClear,
            TestTopology::HttpsParentClear,
            TestTopology::HttpParentTls,
            TestTopology::HttpsParentTls,
        ] {
            for (selected, ingress) in [
                (HttpProtocol::Http1, HttpVersion::Http2),
                (HttpProtocol::Http2, HttpVersion::Http11),
                (HttpProtocol::Http1, HttpVersion::Http11),
                (HttpProtocol::Http2, HttpVersion::Http2),
            ] {
                let (captured, connect, _) = run_topology(topology, selected, ingress, false).await;
                assert_topology_capture(topology, selected, ingress, &captured);
                assert_eq!(
                    connect.is_some(),
                    matches!(
                        topology,
                        TestTopology::HttpParentTls | TestTopology::HttpsParentTls
                    )
                );
            }
        }
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn named_endpoint_transport_is_independent_from_logical_scheme() {
        for topology in [
            TestTopology::EndpointHttpToHttp,
            TestTopology::EndpointHttpToHttps,
            TestTopology::EndpointHttpsToHttp,
            TestTopology::EndpointHttpsToHttps,
        ] {
            for (selected, ingress) in [
                (HttpProtocol::Http1, HttpVersion::Http2),
                (HttpProtocol::Http2, HttpVersion::Http11),
                (HttpProtocol::Http1, HttpVersion::Http11),
                (HttpProtocol::Http2, HttpVersion::Http2),
            ] {
                let (captured, connect, _) = run_topology(topology, selected, ingress, false).await;
                assert_topology_capture(topology, selected, ingress, &captured);
                assert!(connect.is_none());
            }
        }
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn h2_named_endpoint_uses_upstream_authority_on_the_tls_and_http_hops() {
        let observed_sni = Arc::new(Mutex::new(None));
        let (captured, connect, _) = run_topology_with_parent_presentation(
            TestTopology::EndpointHttpsToHttps,
            HttpProtocol::Http2,
            HttpVersion::Http11,
            false,
            TopologyOverrides {
                upstream_authority: Some("parent.example"),
                observed_sni: Some(Arc::clone(&observed_sni)),
                ..TopologyOverrides::default()
            },
        )
        .await;

        assert!(connect.is_none());
        assert_eq!(
            observed_sni.lock().unwrap().as_deref(),
            Some("parent.example")
        );
        assert_eq!(captured.version, Version::HTTP_2);
        assert_eq!(captured.uri, "https://parent.example/canonical?q=1");
        assert!(!captured.headers.contains_key("host"));
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn selected_pool_member_preserves_exact_http_and_tls_authority() {
        let (captured, connect, _) = run_topology_with_parent_presentation(
            TestTopology::EndpointHttpToHttp,
            HttpProtocol::Http1,
            HttpVersion::Http2,
            false,
            TopologyOverrides {
                upstream_authority: Some("parent.example"),
                selected_pool_route: true,
                ..TopologyOverrides::default()
            },
        )
        .await;
        assert!(connect.is_none());
        assert_eq!(captured.version, Version::HTTP_11);
        assert_eq!(captured.uri, "/canonical?q=1");
        assert_eq!(captured.headers["host"], "parent.example");

        for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
            let observed_sni = Arc::new(Mutex::new(None));
            let (captured, connect, _) = run_topology_with_parent_presentation(
                TestTopology::EndpointHttpsToHttps,
                protocol,
                HttpVersion::Http11,
                false,
                TopologyOverrides {
                    upstream_authority: Some("parent.example"),
                    observed_sni: Some(Arc::clone(&observed_sni)),
                    selected_pool_route: true,
                    ..TopologyOverrides::default()
                },
            )
            .await;
            assert!(connect.is_none());
            assert_eq!(
                observed_sni.lock().unwrap().as_deref(),
                Some("parent.example")
            );
            if protocol == HttpProtocol::Http1 {
                assert_eq!(captured.version, Version::HTTP_11);
                assert_eq!(captured.uri, "/canonical?q=1");
                assert_eq!(captured.headers["host"], "parent.example");
            } else {
                assert_eq!(captured.version, Version::HTTP_2);
                assert_eq!(captured.uri, "https://parent.example/canonical?q=1");
                assert!(!captured.headers.contains_key("host"));
            }
        }
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn named_endpoint_publishes_managed_credentials_on_the_origin_hop() {
        for topology in [
            TestTopology::EndpointHttpToHttp,
            TestTopology::EndpointHttpToHttps,
        ] {
            for selected in [HttpProtocol::Http1, HttpProtocol::Http2] {
                let (captured, connect, calls) =
                    run_topology(topology, selected, HttpVersion::Http2, true).await;
                assert_topology_capture(topology, selected, HttpVersion::Http2, &captured);
                assert!(connect.is_none());
                assert_eq!(captured.headers["authorization"], "Bearer nested-secret");
                assert_eq!(calls.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn parent_hop_uses_the_selected_origin_protocol() {
        for topology in [
            TestTopology::HttpParentClear,
            TestTopology::HttpsParentClear,
        ] {
            let (captured, connect, _) =
                run_topology(topology, HttpProtocol::Http2, HttpVersion::Http11, false).await;
            assert_topology_capture(
                topology,
                HttpProtocol::Http2,
                HttpVersion::Http11,
                &captured,
            );
            assert!(connect.is_none());
        }
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn http_parent_receives_canonical_absolute_form() {
        let (captured, connect, _) = run_topology(
            TestTopology::HttpParentClear,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            false,
        )
        .await;
        assert_topology_capture(
            TestTopology::HttpParentClear,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            &captured,
        );
        assert!(connect.is_none());
        assert!(!captured.headers.contains_key("proxy-authorization"));
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn acl_parent_presentation_is_confined_to_the_immediate_parent_hop() {
        const BEARER: &[u8] = b"acl-parent-bearer-0123456789abcd";

        let (captured, connect, _) = run_topology_with_parent_presentation(
            TestTopology::HttpParentClear,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            false,
            TopologyOverrides {
                parent_bearer: Some(BEARER),
                ..TopologyOverrides::default()
            },
        )
        .await;
        assert_eq!(captured.uri, "http://origin.example:8080/canonical?q=1");
        assert_eq!(
            captured.headers[HTTP_IDENTITY_TOKEN_HEADER].as_bytes(),
            BEARER
        );
        assert!(connect.is_none());

        let (captured, connect, _) = run_topology(
            TestTopology::HttpParentClear,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            false,
        )
        .await;
        assert!(!captured.headers.contains_key(HTTP_IDENTITY_TOKEN_HEADER));
        assert!(connect.is_none());

        let (captured, connect, _) = run_topology_with_parent_presentation(
            TestTopology::HttpParentTls,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            false,
            TopologyOverrides {
                parent_bearer: Some(BEARER),
                ..TopologyOverrides::default()
            },
        )
        .await;
        let connect = connect.unwrap();
        assert!(
            connect.contains("x-aw-identity-token: acl-parent-bearer-0123456789abcd\r\n"),
            "ACL parent CONNECT omitted its bearer: {connect:?}"
        );
        assert!(!captured.headers.contains_key(HTTP_IDENTITY_TOKEN_HEADER));

        let (captured, connect, _) = run_topology(
            TestTopology::HttpParentTls,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            false,
        )
        .await;
        assert!(!connect.unwrap().contains(HTTP_IDENTITY_TOKEN_HEADER));
        assert!(!captured.headers.contains_key(HTTP_IDENTITY_TOKEN_HEADER));
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn combined_credential_and_acl_parent_overflow_is_rejected_before_network() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let origin = semantic_url(HttpScheme::Http, "origin.example", 8080, "/canonical");
        let parent = CanonicalUrl::new(
            HttpScheme::Http,
            CanonicalAuthority::new(
                HttpScheme::Http,
                CanonicalHost::new("parent.example".to_owned()).unwrap(),
                8081,
            )
            .unwrap(),
            "/",
            None,
        )
        .unwrap();
        let route = Route::AclProxyParent {
            target: parent.clone(),
            security: TransportSecurity::Cleartext,
        };
        let harness = ForwardingDevHarness::new(
            ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap(),
        );
        let network = Arc::new(
            harness
                .map_local_parent(&parent, endpoint)
                .unwrap()
                .into_standalone_guard(),
        );
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1)
                .unwrap();
        let fixture = exchange_with_options(
            endpoint,
            Some(origin),
            HttpVersion::Http11,
            None,
            TestClock::running(),
            identity,
            Some(&reference),
            HttpProtocol::Http1,
            route.clone(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            repeated_headers(MAX_HEADER_HYGIENE_FIELDS - 2),
            None,
            &network,
        )
        .await;
        let executor = ForwardingExecutor::activate(
            Arc::clone(&network),
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            TlsTrust::Insecure,
            allowed_routes(&fixture.snapshot, route),
            Some(ParentProxyAuthentication::AclProxy(
                AclProxyParentPresentation::new(
                    SensitiveBearer::new(b"acl-parent-bearer-0123456789abcd").unwrap(),
                ),
            )),
            None,
            &fixture.snapshot,
            &ForwardingCancellation::new(),
        )
        .unwrap();
        let plan = fixture.exchange.plan_arc();
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_credentials(static_credentials(
            plan,
            reference,
            b"nested-secret".to_vec(),
            Arc::new(AtomicUsize::new(0)),
        ));
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::Limit);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "combined credential and ACL parent projection reached network connect"
        );
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn https_parent_negotiates_tls_before_absolute_form_forwarding() {
        let (captured, connect, _) = run_topology(
            TestTopology::HttpsParentClear,
            HttpProtocol::Http2,
            HttpVersion::Http11,
            false,
        )
        .await;
        assert_topology_capture(
            TestTopology::HttpsParentClear,
            HttpProtocol::Http2,
            HttpVersion::Http11,
            &captured,
        );
        assert!(connect.is_none());
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn parent_connect_carries_no_origin_credentials() {
        let (captured, connect, calls) = run_topology(
            TestTopology::HttpParentTls,
            HttpProtocol::Http1,
            HttpVersion::Http11,
            true,
        )
        .await;
        let connect = connect.unwrap().to_ascii_lowercase();
        assert!(connect.starts_with("connect origin.example:443 http/1.1\r\n"));
        assert!(connect.contains("\r\nhost: origin.example:443\r\n"));
        assert!(!connect.contains("authorization"));
        assert!(!connect.contains("/canonical"));
        assert_eq!(captured.headers["authorization"], "Bearer nested-secret");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn https_parent_connect_keeps_origin_credentials_inside_nested_tls() {
        let (captured, connect, calls) = run_topology(
            TestTopology::HttpsParentTls,
            HttpProtocol::Http2,
            HttpVersion::Http11,
            true,
        )
        .await;
        let connect = connect.unwrap().to_ascii_lowercase();
        assert!(connect.starts_with("connect origin.example:443 http/1.1\r\n"));
        assert!(!connect.contains("authorization"));
        assert!(!connect.contains("/canonical"));
        assert_eq!(captured.headers["authorization"], "Bearer nested-secret");
        assert!(!captured.headers.contains_key("proxy-authorization"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn header_values(head: &ForwardingResponseHead, name: &str) -> Vec<Vec<u8>> {
        head.headers()
            .iter()
            .filter(|field| field.name().as_str() == name)
            .map(|field| field.value().as_bytes().to_vec())
            .collect()
    }

    const VALID_UPGRADE_RESPONSE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\
Connection: x-private, Upgrade\r\n\
Upgrade: test-echo\r\n\
x-private: remove\r\n\r\n";

    #[tokio::test]
    async fn successful_upgrade_observes_only_one_response_head() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let response_heads = Arc::new(AtomicUsize::new(0));
        let local_responses = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .await
        .with_observation(LocalResponseObservation {
            responses: Arc::clone(&local_responses),
            response_heads: Some(Arc::clone(&response_heads)),
        });
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request_head(&mut stream).await;
            stream.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
            let mut remainder = Vec::new();
            stream.read_to_end(&mut remainder).await.unwrap();
            remainder
        });

        let response = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();

        assert_eq!(response_heads.load(Ordering::SeqCst), 1);
        assert!(local_responses.lock().unwrap().is_empty());
        assert_eq!(finish_upgrade_response(response).await.status(), 101);
        assert_eq!(server.await.unwrap(), [] as [u8; 0]);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed]
        );
    }

    #[tokio::test]
    async fn rejected_upgrade_preparation_deadline_observes_only_the_local_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = ManualClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock.clone(),
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let response_heads = Arc::new(AtomicUsize::new(0));
        let local_responses = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .await
        .with_observation(LocalResponseObservation {
            responses: Arc::clone(&local_responses),
            response_heads: Some(Arc::clone(&response_heads)),
        });
        let server_clock = Arc::clone(&clock);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            server_clock.set(10_000);
            stream.shutdown().await.unwrap();
        });

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;

        assert!(matches!(
            expect_error(&result),
            ForwardingError::Timeout {
                cause: crate::HttpTerminalCause::RequestTimeout,
                ..
            }
        ));
        server.await.unwrap();
        assert_eq!(response_heads.load(Ordering::SeqCst), 0);
        assert_eq!(
            *local_responses.lock().unwrap(),
            [ForwardingLocalResponse::new(504, "request timed out\n")]
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn upgrade_handshake_returns_one_privately_owned_transport_and_driver() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_http_request_head(&mut stream).await;
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("POST /resource HTTP/1.1\r\n"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("connection: upgrade\r\n")
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("upgrade: test-echo\r\n")
            );
            stream.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
            let mut command = [0_u8; 4];
            stream.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"ping");
            stream.write_all(b"pong").await.unwrap();
            let mut remainder = Vec::new();
            stream.read_to_end(&mut remainder).await.unwrap();
            remainder
        });

        let response = executor
            .execute(fixture.exchange, target, resources)
            .await
            .unwrap();
        let (head, state) = response.into_state();
        let ForwardingResponseState::Upgrade(upgrade) = state else {
            panic!("switching response returned an ordinary response");
        };
        assert_eq!(header_values(&head, "connection"), [b"upgrade".to_vec()]);
        assert_eq!(header_values(&head, "upgrade"), [b"test-echo".to_vec()]);
        assert_eq!(header_values(&head, "x-private"), [] as [Vec<u8>; 0]);
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        let PrivateUpstreamUpgrade {
            on_upgrade,
            driver,
            admission,
            retention,
            cancellation,
            mut terminal,
            body_errors,
            observation: _,
            handshake,
            downstream_extension_headers: _,
            request_extension_headers: _,
            response_extension_headers: _,
            downstream_abort,
            clock,
            absolute_deadline,
        } = *upgrade;
        assert!(downstream_abort.is_none());
        let mut upstream = TokioIo::new(on_upgrade.await.unwrap());
        upstream.write_all(b"ping").await.unwrap();
        upstream.flush().await.unwrap();
        let mut response = [0_u8; 4];
        upstream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"pong");
        upstream.shutdown().await.unwrap();
        drop(upstream);
        join_response_driver(
            driver,
            &cancellation,
            clock,
            absolute_deadline,
            Some(&body_errors),
        )
        .await
        .unwrap();
        terminal
            .begin_finish(ForwardingTerminalOutcome::Completed)
            .unwrap()
            .await
            .unwrap();
        terminal.complete();
        drop((admission, retention, handshake));
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(server.await.unwrap(), [] as [u8; 0]);
    }

    #[tokio::test]
    async fn dropping_unconsumed_upgrade_response_releases_and_abandons_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_http_request_head(&mut stream).await;
            stream.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
            let mut remainder = Vec::new();
            stream.read_to_end(&mut remainder).await.unwrap();
        });

        let response = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        assert_eq!(response.head().status(), 101);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        drop(response);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        assert!(outcomes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn upgrade_requires_checked_admission_before_origin_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );

        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::Binding);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn upgrade_waits_for_complete_fixed_and_streamed_request_bodies() {
        for framing in [BodyFraming::ContentLength(4), BodyFraming::Chunked] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let clock = TestClock::running();
            let network = network();
            let fixture = upgrade_exchange(
                listener.local_addr().unwrap(),
                clock.clone(),
                framing,
                runtime_body(
                    vec![b"bo".to_vec(), b"dy".to_vec()],
                    clock,
                    crate::test_body_budget(128 * 1024).unwrap(),
                ),
                Vec::new(),
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let target = fixture.target;
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let resources = upgrade_resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::clone(&outcomes),
                Arc::new(AtomicUsize::new(0)),
            )
            .await;
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let head = String::from_utf8(read_http_request_head(&mut stream).await).unwrap();
                match framing {
                    BodyFraming::ContentLength(4) => {
                        assert!(head.to_ascii_lowercase().contains("content-length: 4\r\n"));
                        let mut body = [0_u8; 4];
                        stream.read_exact(&mut body).await.unwrap();
                        assert_eq!(&body, b"body");
                    }
                    BodyFraming::Chunked => {
                        assert!(
                            head.to_ascii_lowercase()
                                .contains("transfer-encoding: chunked\r\n")
                        );
                        let wire = read_chunked_request_body(&mut stream).await;
                        assert!(wire.windows(2).any(|window| window == b"bo"));
                        assert!(wire.windows(2).any(|window| window == b"dy"));
                        assert!(wire.ends_with(b"0\r\n\r\n"));
                    }
                    _ => unreachable!(),
                }
                stream.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
                let mut trailing = Vec::new();
                stream.read_to_end(&mut trailing).await.unwrap();
            });

            let response = executor
                .execute(fixture.exchange, target, resources)
                .await
                .unwrap_or_else(|error| panic!("{framing:?}: {error:?}"));
            finish_upgrade_response(response).await;
            server.await.unwrap();
            assert_eq!(
                *outcomes.lock().unwrap(),
                [ForwardingTerminalOutcome::Completed]
            );
        }
    }

    #[tokio::test]
    async fn upgrade_request_body_preserves_limit_and_deadline_classification() {
        for (body_error, expected) in [
            (
                RuntimeError::LimitExceeded,
                ForwardingError::RequestBodyTooLarge,
            ),
            (
                RuntimeError::DeadlineExceeded,
                ForwardingError::Timeout {
                    cause: crate::HttpTerminalCause::RequestTimeout,
                    deadline_millis: None,
                },
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let clock = TestClock::running();
            let body = failing_runtime_body(body_error, None, clock.clone());
            let network = network();
            let fixture = upgrade_exchange(
                listener.local_addr().unwrap(),
                clock,
                BodyFraming::Chunked,
                body,
                Vec::new(),
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let resources = upgrade_resources(
                fixture.exchange.plan(),
                fixture.cancellation.clone(),
                Arc::new(AtomicUsize::new(0)),
                Arc::clone(&outcomes),
                Arc::new(AtomicUsize::new(0)),
            )
            .await;
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut remainder = Vec::new();
                stream.read_to_end(&mut remainder).await.unwrap();
            });

            let result = executor
                .execute(fixture.exchange, fixture.target, resources)
                .await;
            assert_eq!(expect_error(&result), expected);
            server.await.unwrap();
            assert_eq!(
                *outcomes.lock().unwrap(),
                [ForwardingTerminalOutcome::Failed]
            );
        }
    }

    #[tokio::test]
    async fn upgrade_rejects_101_before_request_flush_completion() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::ContentLength(4),
            runtime_body(
                vec![b"body".to_vec()],
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        drop(listener);
        let (client, mut server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            read_http_request_head(&mut server).await;
            let mut body = [0_u8; 4];
            server.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"body");
            server.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
            let mut remainder = Vec::new();
            server.read_to_end(&mut remainder).await.unwrap();
        });
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let result = send_upgrade_over_stream(
            network,
            fixture,
            FlushPendingIo { inner: client },
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        )
        .await;
        assert_eq!(expect_error(&result), ForwardingError::Upgrade);
        tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejected_upgrade_returns_an_owned_ordinary_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        )
        .await;
        let server = tokio::spawn(read_request_and_respond(
            listener,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: x-private\r\nx-private: remove\r\n\r\ndenied",
        ));

        let outcome = executor
            .execute(fixture.exchange, target, resources)
            .await
            .unwrap();
        assert_eq!(outcome.head().status(), 403);
        assert_eq!(
            header_values(outcome.head(), "connection"),
            [] as [Vec<u8>; 0]
        );
        assert_eq!(
            header_values(outcome.head(), "x-private"),
            [] as [Vec<u8>; 0]
        );
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        let (_, mut body) = outcome.into_parts().expect("expected ordinary response");
        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.as_bytes(), b"denied");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        drop(chunk);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejected_upgrade_actor_owns_the_downstream_abort_capability() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let aborts = Arc::new(AtomicUsize::new(0));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await
        .with_downstream_abort(RecordingDownstreamAbort(Arc::clone(&aborts)));
        let server = tokio::spawn(read_request_and_respond(
            listener,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 131073\r\n\r\n",
        ));

        let outcome = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        let (_, mut body) = outcome.into_parts().expect("expected ordinary response");
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_switching_response_aborts_the_owned_driver() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_http_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
                .await
                .unwrap();
            let mut remainder = Vec::new();
            stream.read_to_end(&mut remainder).await.unwrap();
        });

        let result = executor.execute(fixture.exchange, target, resources).await;
        assert_eq!(expect_error(&result), ForwardingError::Http);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn early_upgrade_shutdown_releases_request_and_response_resources() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let source_drops = Arc::new(AtomicUsize::new(0));
        let body = RuntimeBody::new(
            Box::pin(PrefixThenPendingSource {
                phase: 0,
                dropped: Arc::clone(&source_drops),
            }),
            BodyBounds::new(128 * 1024, 128 * 1024, 128 * 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::test_body_budget(128 * 1024).unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock,
            BodyFraming::ContentLength(64 * 1024),
            body,
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_http_request_head(&mut stream).await;
            let mut prefix = [0_u8; 11];
            stream.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"body-prefix");
            stream.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
            let mut remainder = Vec::new();
            stream.read_to_end(&mut remainder).await.unwrap();
        });

        let result = executor.execute(fixture.exchange, target, resources).await;
        assert_eq!(expect_error(&result), ForwardingError::Upgrade);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source_drops.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn product_owned_response_headers_are_removed_before_processing_on_h1_and_h2() {
        let fixture = exchange(
            "127.0.0.1:8080".parse().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            &network(),
        )
        .await;
        let policy = crate::HttpIngressHeaderPolicy::new(
            vec![],
            vec![],
            vec![AccessHeaderName::new("x-product-rejection").unwrap()],
        )
        .unwrap();
        for version in [Version::HTTP_11, Version::HTTP_2] {
            for status in [200, 403, 500] {
                let response = http::Response::builder()
                    .version(version)
                    .status(status)
                    .header("X-Product-Rejection", "content_rejected")
                    .header("x-product-rejection", "forged-duplicate")
                    .header("x-public", "visible")
                    .body(())
                    .unwrap();
                let head = prepare_response_head(
                    version,
                    status,
                    response.headers(),
                    fixture.exchange.plan(),
                    &policy,
                )
                .unwrap();
                assert_eq!(
                    header_values(&head, "x-product-rejection"),
                    [] as [Vec<u8>; 0]
                );
                assert_eq!(header_values(&head, "x-public"), [b"visible".to_vec()]);
            }
        }
    }

    #[tokio::test]
    async fn response_mutations_are_followed_by_shared_sanitation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            runtime_body(
                Vec::new(),
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            vec![append_response_mutation("x-repeat", &[b"three"])],
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let server = tokio::spawn(read_request_and_respond(
            listener,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: x-private\r\nx-private: remove\r\nx-repeat: one\r\nx-repeat: two\r\n\r\n",
        ));

        let outcome = executor
            .execute(fixture.exchange, target, resources)
            .await
            .unwrap();
        assert_eq!(
            header_values(outcome.head(), "x-repeat"),
            [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
        );
        assert_eq!(
            header_values(outcome.head(), "connection"),
            [] as [Vec<u8>; 0]
        );
        assert_eq!(
            header_values(outcome.head(), "x-private"),
            [] as [Vec<u8>; 0]
        );
        let (_, mut body) = outcome.into_parts().expect("expected ordinary response");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn switching_protocols_is_revalidated_after_response_mutations() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let mut body = runtime_body(
            Vec::new(),
            clock.clone(),
            crate::test_body_budget(128 * 1024).unwrap(),
        );
        body.ingress_header_policy = crate::HttpIngressHeaderPolicy::new(
            vec![],
            vec![],
            vec![AccessHeaderName::new("x-product-rejection").unwrap()],
        )
        .unwrap();
        let fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::None,
            body,
            vec![
                append_response_mutation("x-policy", &[b"one", b"two"]),
                append_response_mutation("x-product-rejection", &[b"content_rejected"]),
            ],
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let server = tokio::spawn(read_request_and_respond(listener, VALID_UPGRADE_RESPONSE));

        let outcome = executor
            .execute(fixture.exchange, target, resources)
            .await
            .unwrap();
        let head = finish_upgrade_response(outcome).await;
        assert_eq!(
            header_values(&head, "x-product-rejection"),
            [] as [Vec<u8>; 0]
        );
        assert_eq!(header_values(&head, "connection"), [b"upgrade".to_vec()]);
        assert_eq!(header_values(&head, "upgrade"), [b"test-echo".to_vec()]);
        assert_eq!(
            header_values(&head, "x-policy"),
            [b"one".to_vec(), b"two".to_vec()]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn direct_http1_forwarding_preserves_valid_raw_chunked_trailers() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sequence, X-Other\r\n\r\nd\r\nresponse-body\r\n0\r\nX-Sequence: first\r\nX-Other: middle\r\nX-Sequence: second\r\n\r\n";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let response_limits = BodyLimits::new(1024, 1024, 1, 1, 1024, 3, 44).unwrap();
        let fixture = exchange_with_options_and_trailer_policy(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http11,
            None,
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Vec::new(),
            None,
            TrailerPolicy::Deny,
            Some(response_limits),
            &network,
        )
        .await;
        let executor = executor(Arc::clone(&network), &fixture);
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let server = tokio::spawn(read_request_and_respond(listener, RESPONSE));

        let outcome = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        assert_eq!(outcome.head().status(), 200);
        let (_, mut body) = outcome.into_parts().expect("expected ordinary response");
        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.as_bytes(), b"response-body");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let trailers = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap()
            .expect("valid raw HTTP/1.1 trailers must survive upstream ingestion");
        assert_eq!(trailers.len(), 3);
        assert_eq!(trailers[0].name().as_str(), "x-sequence");
        assert_eq!(trailers[0].value().as_bytes(), b"first");
        assert_eq!(trailers[1].name().as_str(), "x-other");
        assert_eq!(trailers[1].value().as_bytes(), b"middle");
        assert_eq!(trailers[2].name().as_str(), "x-sequence");
        assert_eq!(trailers[2].value().as_bytes(), b"second");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn raw_http1_origin_trailers_retain_global_order_on_downstream_wire() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sequence, X-Other\r\n\r\nd\r\nresponse-body\r\n0\r\nX-Sequence: first\r\nX-Other: middle\r\nX-Sequence: second\r\n\r\n";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let response_limits = BodyLimits::new(1024, 1024, 1, 1, 1024, 3, 44).unwrap();
        let fixture = exchange_with_options_and_trailer_policy(
            listener.local_addr().unwrap(),
            None,
            HttpVersion::Http11,
            None,
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Vec::new(),
            None,
            TrailerPolicy::Deny,
            Some(response_limits),
            &network,
        )
        .await;
        let executor = executor(Arc::clone(&network), &fixture);
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let origin = tokio::spawn(read_request_and_respond(listener, RESPONSE));
        let outcome = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        let response = crate::downstream_response::forwarded_response(
            outcome,
            Box::new(()),
            &HttpMethod::new("GET").unwrap(),
            HttpVersion::Http11,
        )
        .await
        .unwrap();

        let response = Arc::new(Mutex::new(Some(response)));
        let (mut client, server_io) = tokio::io::duplex(8 * 1024);
        let downstream = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_| {
                let response = response
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("one downstream request");
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
            let mut http = hyper::server::conn::http1::Builder::new();
            http.keep_alive(false);
            http.serve_connection(TokioIo::new(server_io), service)
                .await
                .unwrap();
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: downstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        downstream.await.unwrap();
        origin.await.unwrap();

        let first = wire
            .windows(b"x-sequence: first".len())
            .position(|bytes| bytes == b"x-sequence: first")
            .expect("first repeated trailer is published");
        let middle = wire
            .windows(b"x-other: middle".len())
            .position(|bytes| bytes == b"x-other: middle")
            .expect("interleaved trailer is published");
        let second = wire
            .windows(b"x-sequence: second".len())
            .position(|bytes| bytes == b"x-sequence: second")
            .expect("second repeated trailer is published");
        assert!(first < middle && middle < second, "wire={wire:?}");
    }

    #[tokio::test]
    async fn direct_forwarding_delivers_body_trailers_and_retains_lifetime() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let expected_target = origin(listener.local_addr().unwrap()).as_str().to_owned();
        let network = network();
        let fixture = exchange_with_protocol(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(Arc::clone(&network), &fixture);
        let cancellation = fixture.cancellation.clone();
        let target = fixture.target;
        let server = tokio::spawn(serve_h2_response(listener));
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            cancellation,
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );

        let outcome = executor
            .execute(fixture.exchange, target, resources)
            .await
            .unwrap();
        assert_eq!(outcome.head().status(), 200);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        let (_, mut body) = outcome.into_parts().expect("expected ordinary response");
        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.as_bytes(), b"hello");
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let trailers = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers[0].name().as_str(), "x-result");
        assert_eq!(trailers[0].value().as_bytes(), b"done");
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        drop(chunk);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(server.await.unwrap(), expected_target);
    }

    #[tokio::test]
    async fn upstream_h2_forbidden_trailer_never_reaches_h1_wire() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange_with_protocol(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(Arc::clone(&network), &fixture);
        let server = tokio::spawn(serve_h2_response_with_trailer(
            listener,
            "authorization",
            "blocked",
        ));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let outcome = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        let response = crate::downstream_response::forwarded_response(
            outcome,
            Box::new(()),
            &HttpMethod::new("GET").unwrap(),
            HttpVersion::Http11,
        )
        .await
        .unwrap();

        let response = Arc::new(Mutex::new(Some(response)));
        let (mut client, server_io) = tokio::io::duplex(8 * 1024);
        let downstream = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_| {
                let response = response
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("one downstream request");
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
            let mut http = hyper::server::conn::http1::Builder::new();
            http.keep_alive(false);
            http.serve_connection(TokioIo::new(server_io), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: downstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        assert!(downstream.await.unwrap().is_err());
        server.await.unwrap();
        assert!(wire.windows(5).any(|bytes| bytes == b"hello"));
        assert!(!wire.windows(13).any(|bytes| bytes == b"authorization"));
    }

    #[tokio::test]
    async fn h2_header_list_authority_accepts_exact_trailer_allocation() {
        // `x` + 95 value bytes + RFC 32-byte field overhead is exactly 128.
        // This also leaves room for Hyper's ordinary `:status` and Date fields.
        let trailers = receive_h2_trailers_at_header_list_boundary(95, 129)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trailers["x"].as_bytes(), vec![b'a'; 95]);
    }

    #[tokio::test]
    async fn h2_header_list_authority_rejects_trailer_allocation_one_over() {
        // h2 0.3 retains only calculated sizes strictly below the configured value.
        let result = receive_h2_trailers_at_header_list_boundary(96, 129).await;
        match result {
            Err(_) | Ok(None) => {}
            Ok(Some(trailers)) => assert!(trailers.is_empty()),
        }
    }

    #[tokio::test]
    async fn foreign_target_binding_is_rejected_before_dial() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            &target_network,
        )
        .await;
        let executor_network = network();
        let executor = executor(executor_network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let target = fixture.target;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            cancellation,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );
        let result = executor.execute(fixture.exchange, target, resources).await;
        assert_eq!(expect_error(&result), ForwardingError::Binding);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cancellation_capability_substitution_is_rejected_before_dial() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );

        let result = executor.execute(fixture.exchange, target, resources).await;
        assert_eq!(expect_error(&result), ForwardingError::Binding);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn connection_failure_records_failed_terminal_outcome() {
        let closed_endpoint = TcpSocket::new_v4().unwrap();
        closed_endpoint
            .bind("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let endpoint = closed_endpoint.local_addr().unwrap();
        drop(closed_endpoint);
        let network = network();
        let fixture = exchange(
            endpoint,
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let target = fixture.target;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            cancellation,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );

        let result = executor.execute(fixture.exchange, target, resources).await;
        assert_eq!(expect_error(&result), ForwardingError::Network);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unsolicited_switching_response_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            TestClock::running(),
            SnapshotIdentity::new(),
            None,
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let target = fixture.target;
        let server = tokio::spawn(read_request_and_respond(
            listener,
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        ));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            cancellation,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );
        let result = executor.execute(fixture.exchange, target, resources).await;
        assert_eq!(expect_error(&result), ForwardingError::Http);
        assert_ne!(server.await.unwrap(), [] as [u8; 0]);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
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

    struct Reservation;

    impl CredentialBatchReservation for Reservation {
        fn allocate_exact(
            &self,
            _class: CredentialAllocationClass,
            len: usize,
        ) -> Result<Box<dyn CredentialExactBuffer>, CredentialBufferError> {
            Ok(Box::new(ExactBuffer(vec![0; len])))
        }
    }

    struct BufferContext;

    impl CredentialBufferContext for BufferContext {
        fn projected_maximum_allocation_bytes(
            &self,
            _class: CredentialAllocationClass,
            maximum_payload_bytes: usize,
        ) -> Result<u64, CredentialBufferError> {
            u64::try_from(maximum_payload_bytes)
                .ok()
                .and_then(|bytes| bytes.checked_add(16))
                .ok_or(CredentialBufferError::CapacityExhausted)
        }

        fn projected_maximum_conversion_bytes(
            &self,
            maximum_rendered_values: usize,
            _maximum_rendered_payload_bytes: usize,
        ) -> Result<u64, CredentialBufferError> {
            u64::try_from(maximum_rendered_values)
                .ok()
                .and_then(|values| values.checked_mul(16))
                .ok_or(CredentialBufferError::CapacityExhausted)
        }

        fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError> {
            Ok(16)
        }

        fn reserve_batch(
            &self,
            _projection: CredentialResourceProjection,
            _composed_process_peak_bytes: u64,
        ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError> {
            Ok(Arc::new(Reservation))
        }
    }

    struct FailingResolver {
        calls: Arc<AtomicUsize>,
        error: CredentialError,
    }

    struct StaticResolver {
        calls: Arc<AtomicUsize>,
        material: Vec<u8>,
    }

    impl CredentialResolver for StaticResolver {
        fn resolve<'a>(
            &'a self,
            request: CredentialResolutionRequest<'a>,
            _cancellation: &'a dyn credential_core::CredentialCancellation,
        ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let mut writer = request.material_writer(self.material.len())?;
                writer.as_mut_bytes().copy_from_slice(&self.material);
                writer.finish()
            })
        }
    }

    fn static_credentials(
        plan: Arc<ForwardingPlan>,
        reference: CredentialRef,
        material: Vec<u8>,
        calls: Arc<AtomicUsize>,
    ) -> crate::ForwardingCredentials {
        static_credentials_for_purpose(plan, reference, CredentialPurpose::Bearer, material, calls)
    }

    fn static_credentials_for_purpose(
        plan: Arc<ForwardingPlan>,
        reference: CredentialRef,
        purpose: CredentialPurpose,
        material: Vec<u8>,
        calls: Arc<AtomicUsize>,
    ) -> crate::ForwardingCredentials {
        let buffers: Arc<dyn CredentialBufferContext> = Arc::new(BufferContext);
        let preparation = CredentialProgram::prepare(
            CredentialRequestSession::new(Arc::clone(&plan), CredentialProfile::StandaloneTrusted),
            vec![
                CredentialDescriptor::new(
                    reference,
                    purpose,
                    http_access_types::CredentialTransportRequirement::CleartextAllowed,
                    CredentialProfile::StandaloneTrusted,
                    CredentialLimits::new(material.len(), material.len()).unwrap(),
                )
                .unwrap(),
            ],
            buffers,
        )
        .unwrap();
        let peak = preparation.projection().simultaneous_peak_bytes();
        let program = preparation.admit(peak).unwrap();
        crate::ForwardingCredentials::new(plan, program, StaticResolver { calls, material })
            .unwrap()
    }

    impl CredentialResolver for FailingResolver {
        fn resolve<'a>(
            &'a self,
            _request: CredentialResolutionRequest<'a>,
            _cancellation: &'a dyn credential_core::CredentialCancellation,
        ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Err(self.error)))
        }
    }

    async fn execute_with_credential_error(
        credential_error: CredentialError,
    ) -> (
        ForwardingError,
        usize,
        Vec<u8>,
        Vec<ForwardingTerminalOutcome>,
        usize,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1)
                .unwrap();
        let network = network();
        let fixture = exchange(
            listener.local_addr().unwrap(),
            TestClock::running(),
            identity,
            Some(&reference),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let cancellation = fixture.cancellation.clone();
        let target = fixture.target;
        let plan = fixture.exchange.plan_arc();
        let buffers: Arc<dyn CredentialBufferContext> = Arc::new(BufferContext);
        let preparation = CredentialProgram::prepare(
            CredentialRequestSession::new(Arc::clone(&plan), CredentialProfile::StandaloneTrusted),
            vec![
                CredentialDescriptor::new(
                    reference,
                    CredentialPurpose::Bearer,
                    http_access_types::CredentialTransportRequirement::CleartextAllowed,
                    CredentialProfile::StandaloneTrusted,
                    CredentialLimits::new(32, 32).unwrap(),
                )
                .unwrap(),
            ],
            buffers,
        )
        .unwrap();
        let peak = preparation.projection().simultaneous_peak_bytes();
        let program = preparation.admit(peak).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = crate::ForwardingCredentials::new(
            plan,
            program,
            FailingResolver {
                calls: Arc::clone(&calls),
                error: credential_error,
            },
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = resources(
            fixture.exchange.plan(),
            cancellation,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        )
        .with_credentials(credentials);
        let result = executor.execute(fixture.exchange, target, resources).await;
        let error = expect_error(&result);
        let sent = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let recorded = outcomes.lock().unwrap().clone();
        (
            error,
            calls.load(Ordering::SeqCst),
            sent,
            recorded,
            abandons.load(Ordering::SeqCst),
        )
    }

    #[tokio::test]
    async fn credential_failure_occurs_after_handshake_without_sending_request() {
        let (error, calls, sent, outcomes, abandons) =
            execute_with_credential_error(CredentialError::ServiceUnavailable).await;
        assert_eq!(error, ForwardingError::Credential);
        assert_eq!(calls, 1);
        assert_eq!(sent, [] as [u8; 0]);
        assert_eq!(outcomes, [ForwardingTerminalOutcome::Failed]);
        assert_eq!(abandons, 0);
    }

    #[tokio::test]
    async fn credential_cancellation_preserves_cancelled_terminal_outcome() {
        let (error, calls, sent, outcomes, abandons) =
            execute_with_credential_error(CredentialError::Cancelled).await;
        assert_eq!(error, ForwardingError::Cancelled);
        assert_eq!(calls, 1);
        assert_eq!(sent, [] as [u8; 0]);
        assert_eq!(outcomes, [ForwardingTerminalOutcome::Cancelled]);
        assert_eq!(abandons, 0);
    }

    #[tokio::test]
    async fn http2_credentials_publish_after_handshake_and_send_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let (fixture, reference) = credential_exchange(
            listener.local_addr().unwrap(),
            HttpProtocol::Http2,
            Vec::new(),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"h2-secret".to_vec(),
            Arc::clone(&calls),
        );
        let stream_calls = Arc::new(AtomicUsize::new(0));
        let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_h2_capture(
            listener,
            Arc::clone(&stream_calls),
            captured_tx,
        ));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_credentials(credentials);
        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        let headers = captured_rx.await.unwrap();
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        assert_eq!(headers["authorization"], "Bearer h2-secret");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(stream_calls.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http1_credential_publication_accepts_exact_field_capacity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let (fixture, reference) = credential_exchange(
            listener.local_addr().unwrap(),
            HttpProtocol::Http1,
            repeated_headers(MAX_HEADER_HYGIENE_FIELDS - 2),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"exact".to_vec(),
            Arc::clone(&calls),
        );
        let server = tokio::spawn(read_request_and_respond(
            listener,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_credentials(credentials);
        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        let head = String::from_utf8(server.await.unwrap()).unwrap();
        let fields = head
            .split("\r\n")
            .skip(1)
            .filter(|line| !line.is_empty())
            .count();
        assert_eq!(fields, MAX_HEADER_HYGIENE_FIELDS);
        assert_eq!(
            head.to_ascii_lowercase()
                .matches("authorization: bearer exact\r\n")
                .count(),
            1
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn http1_credential_field_overflow_sends_no_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let (fixture, reference) = credential_exchange(
            listener.local_addr().unwrap(),
            HttpProtocol::Http1,
            repeated_headers(MAX_HEADER_HYGIENE_FIELDS - 1),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"x".to_vec(),
            Arc::clone(&calls),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_credentials(credentials);
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::Credential);
        assert_eq!(server.await.unwrap(), [] as [u8; 0]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn http2_credential_byte_overflow_opens_no_stream() {
        let material = vec![b'x'; credential_core::MAX_CREDENTIAL_MATERIAL_BYTES];
        let rendered = material.len() + 7;
        let value_bytes =
            MAX_HEADER_HYGIENE_BYTES - "x-pad".len() - "authorization".len() - rendered + 1;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let (fixture, reference) = credential_exchange(
            listener.local_addr().unwrap(),
            HttpProtocol::Http2,
            one_sized_header(value_bytes),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            material,
            Arc::clone(&calls),
        );
        let stream_calls = Arc::new(AtomicUsize::new(0));
        let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_h2_capture(
            listener,
            Arc::clone(&stream_calls),
            captured_tx,
        ));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_credentials(credentials);
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::Credential);
        assert!(captured_rx.await.is_err());
        assert_eq!(stream_calls.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn upgrade_credential_publication_accepts_exact_field_capacity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let (fixture, reference) = upgrade_credential_exchange(
            listener.local_addr().unwrap(),
            repeated_headers(MAX_HEADER_HYGIENE_FIELDS - 4),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"exact-upgrade".to_vec(),
            Arc::clone(&calls),
        );
        let server = tokio::spawn(read_request_and_respond(
            listener,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        ));
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await
        .with_credentials(credentials);
        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        let head = String::from_utf8(server.await.unwrap()).unwrap();
        let fields = head
            .split("\r\n")
            .skip(1)
            .filter(|line| !line.is_empty())
            .count();
        assert_eq!(fields, MAX_HEADER_HYGIENE_FIELDS);
        assert_eq!(
            head.to_ascii_lowercase()
                .matches("authorization: bearer exact-upgrade\r\n")
                .count(),
            1
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn upgrade_credential_field_overflow_sends_no_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = network();
        let (fixture, reference) = upgrade_credential_exchange(
            listener.local_addr().unwrap(),
            repeated_headers(MAX_HEADER_HYGIENE_FIELDS - 3),
            &network,
        )
        .await;
        let executor = executor(network, &fixture);
        let calls = Arc::new(AtomicUsize::new(0));
        let credentials = static_credentials(
            fixture.exchange.plan_arc(),
            reference,
            b"x".to_vec(),
            Arc::clone(&calls),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await
        .with_credentials(credentials);
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::Credential);
        assert_eq!(server.await.unwrap(), [] as [u8; 0]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn protected_upgrade_rejects_late_credential_extension_insertion_and_releases() {
        for protected in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let network = network();
            let identity = SnapshotIdentity::new();
            let reference =
                CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1)
                    .unwrap();
            let extension_name = AccessHeaderName::new("sec-websocket-extensions").unwrap();
            let clock = TestClock::running();
            let fixture = upgrade_exchange_with_credentials(
                listener.local_addr().unwrap(),
                identity,
                Some(&reference),
                Some(&extension_name),
                true,
                Vec::new(),
                clock.clone(),
                BodyFraming::None,
                runtime_body(
                    Vec::new(),
                    clock.clone(),
                    crate::test_body_budget(128 * 1024).unwrap(),
                ),
                Vec::new(),
                &network,
            )
            .await;
            let plan = fixture.exchange.plan_arc();
            let prepared = build_request_head(&fixture.exchange, &plan, None, None, None).unwrap();
            let framing = fixture.exchange.facts().body().framing();
            let body = ForwardingRequestBody::new(fixture.exchange, None, None);
            let request = private_request(prepared, body, framing).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let credentials = static_credentials_for_purpose(
                Arc::clone(&plan),
                reference,
                CredentialPurpose::CustomHeader(extension_name),
                b"permessage-deflate".to_vec(),
                Arc::clone(&calls),
            );
            let drops = Arc::new(AtomicUsize::new(0));
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let abandons = Arc::new(AtomicUsize::new(0));
            let mut admission = Some(ForwardingAdmission::new(
                &plan,
                Arc::new(crate::TestBodyStorageAccounting),
                DropProbe(Arc::clone(&drops)),
            ));
            let mut retention = Some(ForwardingRetention::new(
                &plan,
                DropProbe(Arc::clone(&drops)),
            ));
            let mut terminal = Some(ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }));
            let (client, mut server) = tokio::io::duplex(4_096);
            let received = tokio::spawn(async move {
                let mut bytes = Vec::new();
                server.read_to_end(&mut bytes).await.unwrap();
                bytes
            });
            let handshake = if protected {
                upgrade_handshake_with_profile(&plan, wire_redaction_profile()).await
            } else {
                upgrade_handshake(&plan).await
            };
            let result = ForwardingExecutor::send_upgrade(
                Box::new(client),
                request,
                Arc::clone(&plan),
                None,
                &mut admission,
                &mut retention,
                fixture.cancellation,
                &mut terminal,
                Some(ForwardingCredentialPublication::Standalone(Box::new(
                    credentials,
                ))),
                handshake,
                Vec::new(),
                None,
                None,
                clock.clone(),
                10_000,
                10_000,
                Arc::new(AtomicU16::new(0)),
            )
            .await;
            let error = expect_error(&result);
            assert_eq!(error, ForwardingError::Upgrade);
            assert_eq!(received.await.unwrap(), [] as [u8; 0]);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            finish_early_terminal(&mut terminal, None, error, clock).await;
            drop(admission.take());
            drop(retention.take());
            assert_eq!(
                *outcomes.lock().unwrap(),
                [ForwardingTerminalOutcome::Failed]
            );
            assert_eq!(abandons.load(Ordering::SeqCst), 0);
            assert_eq!(drops.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn cancellation_and_deadline_stop_execution_before_dial() {
        for immediate_deadline in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let clock = TestClock::running();
            let request_clock: Arc<dyn Clock> = clock.clone();
            let network = network();
            let fixture = exchange(
                listener.local_addr().unwrap(),
                request_clock,
                SnapshotIdentity::new(),
                None,
                &network,
            )
            .await;
            let executor = executor(network, &fixture);
            let target = fixture.target;
            let cancellation = fixture.cancellation.clone();
            if immediate_deadline {
                clock.expire_sleeps();
            } else {
                cancellation.cancel();
            }
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let abandons = Arc::new(AtomicUsize::new(0));
            let resources = resources(
                fixture.exchange.plan(),
                cancellation,
                Arc::new(AtomicUsize::new(0)),
                Arc::clone(&outcomes),
                Arc::clone(&abandons),
            );
            let result = executor.execute(fixture.exchange, target, resources).await;
            let error = expect_error(&result);
            if immediate_deadline {
                assert!(matches!(
                    error,
                    ForwardingError::Timeout {
                        cause: crate::HttpTerminalCause::ConnectTimeout,
                        deadline_millis: Some(_),
                    }
                ));
            } else {
                assert_eq!(error, ForwardingError::Cancelled);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
            assert_eq!(
                *outcomes.lock().unwrap(),
                [if immediate_deadline {
                    ForwardingTerminalOutcome::Failed
                } else {
                    ForwardingTerminalOutcome::Cancelled
                }]
            );
            assert_eq!(abandons.load(Ordering::SeqCst), 0);
        }
    }

    /// A scripted source that yields owned chunks and then an admitted
    /// trailer set through the budget, so the retained body is complete and
    /// replayable with its trailers.
    struct ChunkedTrailerSource {
        chunks: std::collections::VecDeque<Vec<u8>>,
        pending: Option<Vec<u8>>,
        trailers: Option<Vec<(&'static str, &'static [u8])>>,
    }

    impl BodySource for ChunkedTrailerSource {
        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            if let Some(chunk) = self.pending.take() {
                let length = u64::try_from(chunk.len()).unwrap();
                let mut copy = match budget.begin_chunk_copy(length) {
                    Ok(copy) => copy,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                if let Err(error) = copy.push_fragment(&chunk) {
                    return Poll::Ready(Err(error));
                }
                return Poll::Ready(copy.finish().map(BodySourceEvent::Chunk));
            }
            match self.chunks.pop_front() {
                Some(chunk) => {
                    self.pending = Some(chunk);
                    Poll::Ready(Ok(BodySourceEvent::Progress))
                }
                None => Poll::Ready(Ok(BodySourceEvent::End)),
            }
        }

        fn poll_trailers(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            let Some(fields) = self.trailers.take() else {
                return Poll::Ready(Ok(None));
            };
            let count = u64::try_from(fields.len()).unwrap();
            let bytes = fields
                .iter()
                .map(|(name, value)| u64::try_from(name.len() + value.len()).unwrap())
                .sum::<u64>();
            let mut copy = match budget.begin_trailer_copy(count, bytes) {
                Ok(copy) => copy,
                Err(error) => return Poll::Ready(Err(error)),
            };
            for (name, value) in fields {
                if let Err(error) = copy
                    .start_field(name, u64::try_from(value.len()).unwrap())
                    .and_then(|()| copy.push_value_fragment(value))
                    .and_then(|()| copy.finish_field())
                {
                    return Poll::Ready(Err(error));
                }
            }
            copy.poll_finish(context).map(|result| result.map(Some))
        }
    }

    /// Builds a complete replayable HTTP/1.1 chunked request that retains one
    /// admitted trailer and has been replaced with a canonical-identity
    /// entity, as the HTTP unit seam produces it.
    async fn replaced_chunked_request_with_trailer(
        endpoint: SocketAddr,
        clock: Arc<dyn Clock>,
    ) -> RuntimeRequest {
        let body = RuntimeBody::new(
            Box::pin(ChunkedTrailerSource {
                chunks: vec![b"original".to_vec()].into(),
                pending: None,
                trailers: Some(vec![("x-checksum", b"ok".as_slice())]),
            }),
            BodyBounds::new(1024, 1024, 1024, 1, 32, 1_000).unwrap(),
            clock,
            crate::test_body_budget(8192).unwrap(),
            10_000,
        )
        .unwrap();
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            HttpMethod::new("POST").unwrap(),
            origin(endpoint),
            Vec::new(),
            BodyMetadata::new(BodyFraming::Chunked),
            None,
        )
        .unwrap();
        let mut request = RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
            PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
            BodyRepresentation::PreservedContentCoded,
            body,
            10_000,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        while std::future::poll_fn(|context| request.poll_body_chunk(context))
            .await
            .unwrap()
            .is_some()
        {}
        assert!(
            std::future::poll_fn(|context| request.poll_trailers(context))
                .await
                .unwrap()
                .is_some()
        );
        request.replace_body(b"clean-entity").unwrap();
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::CanonicalIdentity
        );
        assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
        assert!(request.retains_trailers());
        request
    }

    #[tokio::test]
    async fn replaced_unit_with_retained_trailers_reaches_an_h2_origin_and_crosses_the_fence() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let request =
            replaced_chunked_request_with_trailer(listener.local_addr().unwrap(), clock).await;
        let mut fixture = exchange_for_request(
            request,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http2,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            TrailerPolicy::Allow,
            None,
            &network,
        )
        .await;
        let outcomes = bind_fence(&mut fixture.exchange);
        let executor = executor(network, &fixture);
        let received = Arc::new(Mutex::new(None));
        let server_received = Arc::clone(&received);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let received = Arc::clone(&server_received);
                async move {
                    let collected = request.into_body().collect().await.unwrap();
                    let trailers = collected
                        .trailers()
                        .map(|trailers| {
                            trailers
                                .iter()
                                .map(|(name, value)| {
                                    (name.as_str().to_owned(), value.as_bytes().to_vec())
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    *received
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some((collected.to_bytes().to_vec(), trailers));
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .body(TestBody::empty())
                            .unwrap(),
                    )
                }
            });
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        assert_eq!(
            fence_outcomes(&outcomes),
            [] as [crate::publication_fence::PublicationFenceOutcome; 0]
        );
        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        server.await.unwrap();
        let (body, trailers) = received
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("origin received the request");
        assert_eq!(body, b"clean-entity");
        assert_eq!(trailers, vec![("x-checksum".to_owned(), b"ok".to_vec())]);
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
    }

    // ---- publication fence and local delivery completion

    struct RecordingFence(Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>);

    impl crate::PublicationFence for RecordingFence {
        fn publication_outcome(self: Box<Self>, outcome: crate::PublicationFenceOutcome) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(outcome);
        }
    }

    fn bind_fence(
        exchange: &mut crate::StandaloneExchange,
    ) -> Arc<Mutex<Vec<crate::PublicationFenceOutcome>>> {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        exchange.unit_effects = Some(crate::unit_processing::HttpUnitEffects {
            fence: Some(crate::publication_fence::SharedPublicationFence::new(
                Box::new(RecordingFence(Arc::clone(&outcomes))),
            )),
            outputs: crate::HttpUnitStagedOutputs::new(),
            outputs_suppressed: false,
            original_selected: false,
            original: None,
            output_grants: Vec::new(),
        });
        outcomes
    }

    fn fence_outcomes(
        outcomes: &Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>,
    ) -> Vec<crate::PublicationFenceOutcome> {
        outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn small_runtime_body(chunks: Vec<Vec<u8>>, clock: Arc<dyn Clock>) -> RuntimeBody {
        RuntimeBody::from_chunks(
            chunks,
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock,
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap()
    }

    async fn ordinary_body_fixture(
        endpoint: SocketAddr,
        framing: BodyFraming,
        body: RuntimeBody,
        clock: Arc<dyn Clock>,
        network: &ForwardingNetworkGuard,
    ) -> ExchangeFixture {
        exchange_with_options(
            endpoint,
            None,
            HttpVersion::Http11,
            Some(framing),
            clock,
            SnapshotIdentity::new(),
            None,
            HttpProtocol::Http1,
            Route::direct_origin(),
            TransportSecurity::Cleartext,
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            Some(body),
            network,
        )
        .await
    }

    #[tokio::test]
    async fn publication_fence_reports_publication_started_after_the_upstream_handoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = small_runtime_body(vec![b"body".to_vec()], clock.clone());
        let network = network();
        let mut fixture = ordinary_body_fixture(
            listener.local_addr().unwrap(),
            BodyFraming::ContentLength(4),
            body,
            clock,
            &network,
        )
        .await;
        let outcomes = bind_fence(&mut fixture.exchange);
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = String::from_utf8(read_http_request_head(&mut stream).await).unwrap();
            assert!(head.to_ascii_lowercase().contains("content-length: 4\r\n"));
            let mut body = [0_u8; 4];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"body");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        // The fence has not been crossed before dispatch.
        assert_eq!(
            fence_outcomes(&outcomes),
            [] as [crate::publication_fence::PublicationFenceOutcome; 0]
        );
        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        server.await.unwrap();
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[tokio::test]
    async fn ordinary_request_fence_reports_handoff_without_http_unit_gate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = RuntimeBody::from_chunks(
            vec![b"body".to_vec()],
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock.clone(),
            crate::BodyBudget::new(
                4096,
                Arc::new(crate::TestBodyStorageAccounting),
                crate::BodyRetention::SinglePass,
            )
            .unwrap(),
            10_000,
        )
        .unwrap();
        let network = network();
        let mut fixture = ordinary_body_fixture(
            listener.local_addr().unwrap(),
            BodyFraming::ContentLength(4),
            body,
            clock,
            &network,
        )
        .await;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        fixture
            .exchange
            .request
            .attach_forwarding_publication_fence(Box::new(RecordingFence(Arc::clone(&outcomes))))
            .unwrap();
        assert!(fixture.exchange.unit_effects.is_none());
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = String::from_utf8(read_http_request_head(&mut stream).await).unwrap();
            assert!(head.to_ascii_lowercase().contains("content-length: 4\r\n"));
            let mut body = [0_u8; 4];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"body");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        // The fence has not been crossed before dispatch.
        assert_eq!(
            fence_outcomes(&outcomes),
            [] as [crate::publication_fence::PublicationFenceOutcome; 0]
        );
        finish_empty_response(
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
                .unwrap(),
        )
        .await;
        server.await.unwrap();
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[tokio::test]
    async fn publication_fence_reports_not_published_when_the_connection_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener);
        let clock = TestClock::running();
        let body = small_runtime_body(vec![b"body".to_vec()], clock.clone());
        let network = network();
        let mut fixture = ordinary_body_fixture(
            endpoint,
            BodyFraming::ContentLength(4),
            body,
            clock,
            &network,
        )
        .await;
        let outcomes = bind_fence(&mut fixture.exchange);
        let executor = executor(network, &fixture);
        let terminal_outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&terminal_outcomes),
            Arc::new(AtomicUsize::new(0)),
        );
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert!(result.is_err());
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::NotPublished]
        );
        assert_eq!(
            *terminal_outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn ordinary_request_fence_reports_not_published_on_connection_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener);
        let clock = TestClock::running();
        let body = small_runtime_body(vec![b"body".to_vec()], clock.clone());
        let network = network();
        let mut fixture = ordinary_body_fixture(
            endpoint,
            BodyFraming::ContentLength(4),
            body,
            clock,
            &network,
        )
        .await;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        fixture
            .exchange
            .request
            .attach_forwarding_publication_fence(Box::new(RecordingFence(Arc::clone(&outcomes))))
            .unwrap();
        assert!(fixture.exchange.unit_effects.is_none());
        let executor = executor(network, &fixture);
        let terminal_outcomes = Arc::new(Mutex::new(Vec::new()));
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&terminal_outcomes),
            Arc::new(AtomicUsize::new(0)),
        );
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert!(result.is_err());
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::NotPublished]
        );
        assert_eq!(
            *terminal_outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn publication_fence_commits_immediately_before_later_transfer_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let body = failing_runtime_body(RuntimeError::LimitExceeded, None, clock.clone());
        let network = network();
        let mut fixture = ordinary_body_fixture(
            listener.local_addr().unwrap(),
            BodyFraming::Chunked,
            body,
            clock,
            &network,
        )
        .await;
        let outcomes = bind_fence(&mut fixture.exchange);
        let executor = executor(network, &fixture);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut remainder = Vec::new();
            let _ = stream.read_to_end(&mut remainder).await;
        });
        let resources = resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        );
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(expect_error(&result), ForwardingError::RequestBodyTooLarge);
        server.await.unwrap();
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[tokio::test]
    async fn upgrade_send_path_reports_publication_started_after_the_handoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let network = network();
        let mut fixture = upgrade_exchange(
            listener.local_addr().unwrap(),
            clock.clone(),
            BodyFraming::ContentLength(4),
            runtime_body(
                vec![b"body".to_vec()],
                clock,
                crate::test_body_budget(128 * 1024).unwrap(),
            ),
            Vec::new(),
            &network,
        )
        .await;
        let outcomes = bind_fence(&mut fixture.exchange);
        let executor = executor(network, &fixture);
        let target = fixture.target;
        let resources = upgrade_resources(
            fixture.exchange.plan(),
            fixture.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_http_request_head(&mut stream).await;
            let mut body = [0_u8; 4];
            stream.read_exact(&mut body).await.unwrap();
            stream.write_all(VALID_UPGRADE_RESPONSE).await.unwrap();
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).await.unwrap();
        });
        let response = executor
            .execute(fixture.exchange, target, resources)
            .await
            .unwrap();
        finish_upgrade_response(response).await;
        server.await.unwrap();
        assert_eq!(
            fence_outcomes(&outcomes),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
    }

    struct DeliveryRecordingObservation {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl ForwardingObservation for DeliveryRecordingObservation {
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

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("local:{}", response.status()));
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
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

        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "delivery:{:?}:{:?}",
                    completion.outcome(),
                    completion.provenance()
                ));
        }
    }

    #[tokio::test]
    async fn downstream_cancellation_before_any_response_emits_a_local_delivery_terminal() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(DeliveryRecordingObservation {
                events: Arc::clone(&events),
            }));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let mut terminal = Some(ForwardingTerminalOwner::new(RecordingTerminal {
            outcomes: Arc::clone(&outcomes),
            abandons,
        }));
        finish_early_terminal(
            &mut terminal,
            Some(&observation),
            ForwardingError::Cancelled,
            TestClock::running(),
        )
        .await;
        // The nested cleanup layer reaches the same path: still exactly one
        // local response and one delivery terminal.
        finish_early_terminal(
            &mut terminal,
            Some(&observation),
            ForwardingError::Cancelled,
            TestClock::running(),
        )
        .await;
        assert_eq!(
            *events.lock().unwrap(),
            ["local:503", "delivery:DownstreamCancelled:Local"]
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Cancelled]
        );

        // A local failure response the listener still has to deliver leaves
        // the delivery terminal to the deliverer, which reports it with
        // local provenance.
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(DeliveryRecordingObservation {
                events: Arc::clone(&events),
            }));
        let mut terminal = Some(ForwardingTerminalOwner::new(RecordingTerminal {
            outcomes: Arc::new(Mutex::new(Vec::new())),
            abandons: Arc::new(AtomicUsize::new(0)),
        }));
        finish_early_terminal(
            &mut terminal,
            Some(&observation),
            ForwardingError::Network,
            TestClock::running(),
        )
        .await;
        assert_eq!(*events.lock().unwrap(), ["local:502"]);
        observation.delivery_complete(crate::ForwardingDeliveryOutcome::Delivered);
        observation.delivery_complete(crate::ForwardingDeliveryOutcome::DeliveryFailed);
        assert_eq!(
            *events.lock().unwrap(),
            ["local:502", "delivery:Delivered:Local"]
        );
        let completion =
            ForwardingDeliveryCompletion::local(crate::ForwardingDeliveryOutcome::DeliveryFailed);
        assert_eq!(
            completion.provenance(),
            crate::ForwardingResponseProvenance::Local
        );
        assert_eq!(
            completion.outcome(),
            crate::ForwardingDeliveryOutcome::DeliveryFailed
        );
    }
}

#[cfg(test)]
mod request_capacity_error_mapping_tests {
    use super::*;

    #[test]
    fn allocator_unavailability_is_local_capacity_and_not_upstream_health_failure() {
        assert_eq!(
            map_stream_request_runtime_error(
                crate::StreamRequestRelayErrorKind::StorageUnavailable
            ),
            RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable),
        );
        let health = StreamRequestHealth::default();
        health.record_relay_error(crate::StreamRequestRelayErrorKind::StorageUnavailable);
        assert_eq!(
            *health.0.lock().unwrap(),
            Some(crate::endpoint_health::PassiveAttemptOutcome::Ignored(
                crate::endpoint_health::PassiveIgnoredOutcome::Capacity,
            )),
        );
    }
}
