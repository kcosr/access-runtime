//! Private conversion from transport-neutral runtime responses to Hyper bodies.

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Buf;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, TRAILER};
use http::{HeaderMap, HeaderValue, Response, StatusCode, Version};
use http_access_types::{HeaderField, HttpMethod, HttpVersion};
use http_body::{Body, Frame, SizeHint};
use hyper::body::{Http1OrderedBody, Http1OrderedTrailers};

use crate::concrete_http::facts::single_content_length;
use crate::concrete_http::headers::concrete_headers;
use crate::downstream_publication::{
    DownstreamBodyPublication, DownstreamFirstByte, DownstreamSegmentAck, QueuedSegmentLease,
    QueuedSegmentState,
};
use crate::forwarding_response::ForwardingResponseFinalDisposition;
use crate::h2_stream_cancellation::H2StreamCancellation;
use crate::{
    BodyChunk, ForwardingResponse, ForwardingResponseBody, ForwardingResponseChunk, RuntimeError,
    RuntimeResponse, RuntimeTrailers,
};
use crate::{
    Clock, ForwardingCancellation, ForwardingDeliveryOutcome, HttpResponseDeliveryError,
    HttpResponseGateError, HttpResponseGateReport, HttpResponseObservation, HttpResponseOriginal,
    HttpResponseOutput, HttpResponseProcessing, HttpResponsePublication, HttpResponseSink,
    HttpResponseSource, HttpResponseSourceChunk, HttpResponseSourceError, SseResponseSource,
    StreamResponseSource,
};

type OpaqueResponseOwner = Box<dyn Send>;

pub(crate) struct DownstreamForwardingTerminal {
    state: Arc<DownstreamForwardingTerminalState>,
}

struct DownstreamForwardingTerminalState {
    completion:
        std::sync::Mutex<Option<tokio::sync::oneshot::Sender<crate::ForwardingTerminalOutcome>>>,
    source_complete: AtomicBool,
    transport_owned: AtomicBool,
}

impl DownstreamForwardingTerminal {
    pub(crate) fn new(
        mut terminal: crate::ForwardingTerminalOwner,
        clock: Arc<dyn Clock>,
        observation: Option<crate::forwarding_resources::SharedForwardingObservation>,
    ) -> Self {
        let lifecycle = terminal.take_lifecycle();
        let local_owner = observation
            .as_ref()
            .and_then(crate::forwarding_resources::SharedForwardingObservation::reserve_listener_local_delivery);
        let (completion, completed) = tokio::sync::oneshot::channel();
        drop(tokio::spawn(async move {
            let outcome = completed
                .await
                .unwrap_or(crate::ForwardingTerminalOutcome::Cancelled);
            if let Some(observation) = observation.as_ref() {
                observation.local_delivery_complete(
                    match outcome {
                        crate::ForwardingTerminalOutcome::Completed => {
                            crate::ForwardingDeliveryOutcome::Delivered
                        }
                        crate::ForwardingTerminalOutcome::Cancelled => {
                            crate::ForwardingDeliveryOutcome::DownstreamCancelled
                        }
                        crate::ForwardingTerminalOutcome::Failed => {
                            crate::ForwardingDeliveryOutcome::DeliveryFailed
                        }
                    },
                    local_owner,
                );
            }
            if let Some(lifecycle) = lifecycle {
                lifecycle.close(match outcome {
                    crate::ForwardingTerminalOutcome::Completed => {
                        crate::HttpTerminalCause::Completed
                    }
                    crate::ForwardingTerminalOutcome::Cancelled => {
                        crate::HttpTerminalCause::Cancelled
                    }
                    crate::ForwardingTerminalOutcome::Failed => {
                        crate::HttpTerminalCause::LocalError
                    }
                });
            }
            let Ok(mut finish) = terminal.begin_finish(outcome) else {
                return;
            };
            let cleanup_deadline = clock.monotonic_millis().saturating_add(5_000);
            let mut deadline = clock.sleep_until(cleanup_deadline);
            tokio::select! {
                biased;
                result = &mut finish => {
                    if result.is_ok() {
                        terminal.complete();
                    }
                }
                () = &mut deadline => {}
            }
        }));
        Self {
            state: Arc::new(DownstreamForwardingTerminalState {
                completion: std::sync::Mutex::new(Some(completion)),
                source_complete: AtomicBool::new(false),
                transport_owned: AtomicBool::new(false),
            }),
        }
    }

    fn source_complete(&self) {
        self.state.source_complete.store(true, Ordering::Release);
    }

    fn source_is_complete(&self) -> bool {
        self.state.source_complete.load(Ordering::Acquire)
    }

    pub(crate) fn hyper_extension(&self) -> hyper::body::AccessRuntimeBodyPublication {
        let terminal = Arc::clone(&self.state);
        hyper::body::AccessRuntimeBodyPublication::new(
            Arc::new(|| None),
            Arc::new(move || {
                if !terminal.source_complete.load(Ordering::Acquire)
                    || terminal.transport_owned.swap(true, Ordering::AcqRel)
                {
                    return None;
                }
                let completed = Arc::clone(&terminal);
                Some(hyper::body::AccessRuntimeBodySegment::new(
                    Arc::new(|| {}),
                    Arc::new(move |succeeded| {
                        completed.finish(if succeeded {
                            crate::ForwardingTerminalOutcome::Completed
                        } else {
                            crate::ForwardingTerminalOutcome::Failed
                        });
                    }),
                ))
            }),
        )
    }

    pub(crate) fn cancelled(self) {
        self.state
            .finish(crate::ForwardingTerminalOutcome::Cancelled);
    }

    pub(crate) fn failed(self) {
        self.state.finish(crate::ForwardingTerminalOutcome::Failed);
    }
}

impl DownstreamForwardingTerminalState {
    fn finish(&self, outcome: crate::ForwardingTerminalOutcome) {
        if let Some(completion) = self
            .completion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = completion.send(outcome);
        }
    }
}

pub(crate) fn retain_forwarding_terminal(
    response: &mut Response<DownstreamResponseBody>,
    terminal: DownstreamForwardingTerminal,
) {
    let head_only = response.version() != Version::HTTP_2 && response.body().is_end_stream();
    response.extensions_mut().insert(terminal.hyper_extension());
    if head_only {
        terminal.source_complete();
    }
    response.body_mut().retain_forwarding_terminal(terminal);
}

/// Binds exchange delivery to the actual local response selected by the
/// listener, including failures before an upstream response was accepted.
pub(crate) fn local_response_terminal(
    response: crate::ForwardingLocalResponse,
    clock: Arc<dyn Clock>,
    observation: Option<crate::forwarding_resources::SharedForwardingObservation>,
) -> DownstreamForwardingTerminal {
    if let Some(observation) = observation.as_ref() {
        observation.observe_local_response_once(&response);
    }
    DownstreamForwardingTerminal::new(
        crate::ForwardingTerminalOwner::new(DetachedTerminal),
        clock,
        observation,
    )
}

/// Terminal owner for a local response that replaced an upstream response
/// whose own forwarding terminal the abandoned forwarding body records.
struct DetachedTerminal;

impl crate::ForwardingTerminal for DetachedTerminal {
    fn finish(
        &mut self,
        _outcome: crate::ForwardingTerminalOutcome,
    ) -> crate::BoxFuture<'static, Result<(), RuntimeError>> {
        Box::pin(async { Ok(()) })
    }

    fn abandon(&mut self) {}
}

#[derive(Clone)]
pub(crate) struct H1ResponseCancellation(Arc<H1ResponseCancellationState>);

struct H1ResponseCancellationState {
    cancelled: AtomicBool,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl H1ResponseCancellation {
    pub(crate) fn new() -> Self {
        Self(Arc::new(H1ResponseCancellationState {
            cancelled: AtomicBool::new(false),
            waker: std::sync::Mutex::new(None),
        }))
    }

    pub(crate) fn cancel(&self) {
        if !self.0.cancelled.swap(true, Ordering::AcqRel)
            && let Some(waker) = self
                .0
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        {
            waker.wake();
        }
    }

    fn poll_cancelled(&self, context: &Context<'_>) -> Poll<()> {
        if self.0.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        let mut waker = self
            .0
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.cancelled.load(Ordering::Acquire) {
            Poll::Ready(())
        } else {
            if waker
                .as_ref()
                .is_none_or(|registered| !registered.will_wake(context.waker()))
            {
                *waker = Some(context.waker().clone());
            }
            Poll::Pending
        }
    }
}

struct ResponseShape {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    suppresses_body: bool,
    h1_content_length: Option<u64>,
}

pub(crate) async fn local_response(
    mut response: RuntimeResponse,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let final_owner = response.final_owner_handle();
    let shape = response_shape(
        response.status(),
        response.headers(),
        downstream_method,
        downstream_version,
    )?;
    let trusted_headers = response.trusted_local_headers.take();
    let mut response = finish_response(
        shape,
        ResponseSource::Local(Box::new(response)),
        final_owner,
        cancellation_for(downstream_version),
    )
    .await?;
    if let Some(headers) = trusted_headers {
        response.extensions_mut().insert(headers);
    }
    Ok(response)
}

/// Converts one ordinary forwarding response while retaining all private
/// product state until the downstream body reaches a terminal state or drops.
pub(crate) async fn forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    response.select(crate::ForwardingResponseSelection::Forwarded);
    let (head, body) = response
        .into_parts()
        .map_err(|_| RuntimeError::InvalidInput)?;
    let shape = response_shape(
        head.status(),
        head.headers(),
        downstream_method,
        downstream_version,
    )?;
    finish_response(
        shape,
        ResponseSource::Forwarded(Box::new(body)),
        Some(opaque_owner),
        cancellation_for(downstream_version),
    )
    .await
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn processed_forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: crate::ForwardingResponseProcessing,
    clock: Arc<dyn Clock>,
    cancellation: ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let body_is_forbidden = downstream_method.as_str() == "HEAD"
        || (100..200).contains(&response.head().status())
        || matches!(response.head().status(), 204 | 205 | 304);
    let crate::ForwardingResponseProcessing {
        stream,
        sse,
        finite,
        mut stream_observation,
        mut sse_observation,
    } = processing;
    let stream_matches = if body_is_forbidden {
        None
    } else {
        stream
            .as_ref()
            .map(|processing| stream_content_type(response.head().headers(), processing.profile()))
    };
    if matches!(stream_matches, Some(Err(()))) {
        let action = stream
            .as_ref()
            .expect("the match result names a stream processor")
            .on_failure();
        return streaming_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            action,
        )
        .await;
    }
    if matches!(stream_matches, Some(Ok(true))) {
        let stream = stream.expect("the selected stream processor is present");
        return stream_processed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            stream,
            stream_observation.take(),
            cancellation,
        )
        .await;
    }
    let sse_matches = if body_is_forbidden {
        None
    } else {
        sse.as_ref()
            .map(|_| exact_media_type(response.head().headers(), b"text/event-stream"))
    };
    if matches!(sse_matches, Some(Err(()))) {
        let action = sse
            .as_ref()
            .expect("the match result names an SSE processor")
            .on_failure();
        return sse_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            action,
        )
        .await;
    }
    if matches!(sse_matches, Some(Ok(true))) {
        let sse = sse.expect("the selected SSE processor is present");
        return sse_processed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            sse,
            sse_observation.take(),
            cancellation,
        )
        .await;
    }
    let passive_stream_matches = if body_is_forbidden {
        false
    } else {
        stream_observation.as_ref().is_some_and(|processing| {
            stream_content_type(response.head().headers(), processing.profile()) == Ok(true)
        })
    };
    if passive_stream_matches {
        return stream_observed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            stream_observation.expect("the selected stream observer is present"),
            &cancellation,
        );
    }
    let passive_sse_matches = !body_is_forbidden
        && sse_observation.as_ref().is_some_and(|_| {
            exact_media_type(response.head().headers(), b"text/event-stream") == Ok(true)
        });
    if passive_sse_matches {
        return sse_observed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            sse_observation.expect("the selected SSE observer is present"),
            &cancellation,
        );
    }
    if let Some(finite) = finite {
        return finite_processed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            finite,
            clock,
            cancellation,
        )
        .await;
    }
    forwarded_response(
        response,
        opaque_owner,
        downstream_method,
        downstream_version,
    )
    .await
}

#[allow(clippy::too_many_lines)]
fn stream_observed_forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: crate::StreamResponseObservationProcessing,
    cancellation: &ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let source_attempt = response.source_attempt_id();
    let sequence = crate::StreamResponseSequence::after_head(0)?;
    let mut tap = processing.attach(
        response.head().headers(),
        source_attempt,
        sequence,
        cancellation.response_scope(),
    );
    // One response scope: this pump and downstream abandonment follow the
    // token the tap's observer was attached with.
    let response_cancellation = tap.cancellation().clone();
    let downstream_cancellation = response_cancellation.clone();
    response.select(crate::ForwardingResponseSelection::Stream);
    let (head, body) = response
        .into_parts()
        .map_err(|_| RuntimeError::InvalidInput)?;
    let shape = response_shape(
        head.status(),
        head.headers(),
        downstream_method,
        downstream_version,
    )?;
    let (commands, receiver) = tokio::sync::mpsc::channel(2);
    drop(tokio::spawn(async move {
        let mut source = crate::ForwardingStreamResponseSource::new(body);
        let mut sink = ActiveResponseSink::new(commands);
        let delivery_error_outcome = || {
            if response_cancellation.is_cancelled() {
                crate::StreamResponseDeliveryOutcome::Cancelled
            } else {
                crate::StreamResponseDeliveryOutcome::Failed
            }
        };
        // Until the source itself reaches End, a downstream publication
        // failure abandons source consumption rather than proving a clean
        // upstream terminal.
        let mut source_outcome = crate::ForwardingSourceOutcome::PolicyCancelled;
        let mut delivery_outcome = crate::StreamResponseDeliveryOutcome::Delivered;
        loop {
            let item = tokio::select! {
                biased;
                () = response_cancellation.cancelled() => {
                    source_outcome = crate::ForwardingSourceOutcome::PolicyCancelled;
                    delivery_outcome = crate::StreamResponseDeliveryOutcome::Cancelled;
                    break;
                }
                item = source.next_item(usize::MAX) => item,
            };
            match item {
                Ok(crate::StreamResponseSourceItem::Data(data)) => {
                    let bytes = data.into_shared_bytes();
                    let (signal, publication) =
                        crate::response_observation::passive_response_publication();
                    tap.try_data(Arc::clone(&bytes), publication);
                    let published = until_response_cancelled(
                        &response_cancellation,
                        sink.publish_passive(bytes.as_slice(), signal, &response_cancellation),
                    )
                    .await;
                    if !matches!(published, Some(Ok(()))) {
                        delivery_outcome = delivery_error_outcome();
                        break;
                    }
                }
                Ok(crate::StreamResponseSourceItem::Trailers(trailers)) => {
                    tap.try_trailers(trailers.clone());
                    if crate::StreamResponseSink::publish_trailers(&mut sink, &trailers)
                        .await
                        .is_err()
                    {
                        delivery_outcome = crate::StreamResponseDeliveryOutcome::Failed;
                        break;
                    }
                }
                Ok(crate::StreamResponseSourceItem::End) => {
                    tap.source_complete(crate::ForwardingSourceOutcome::Complete);
                    let finished = until_response_cancelled(
                        &response_cancellation,
                        crate::StreamResponseSink::finish(&mut sink),
                    )
                    .await;
                    if !matches!(finished, Some(Ok(()))) {
                        delivery_outcome = delivery_error_outcome();
                    }
                    break;
                }
                Err(_) => {
                    source_outcome = crate::ForwardingSourceOutcome::TransportFailure;
                    tap.source_complete(source_outcome);
                    delivery_outcome = crate::StreamResponseDeliveryOutcome::Failed;
                    break;
                }
            }
        }
        tap.source_complete(source_outcome);
        tap.delivery_complete(delivery_outcome);
        if delivery_outcome == crate::StreamResponseDeliveryOutcome::Delivered {
            if let Some(mut delivery) = source.take_final_delivery() {
                delivery.delivered();
            }
        } else {
            source.fail_delivery();
            sink.try_fail(RuntimeError::ServiceFailure);
        }
    }));
    Ok(passive_response_from_commands(
        shape,
        receiver,
        opaque_owner,
        downstream_version,
        downstream_cancellation,
    ))
}

#[allow(clippy::too_many_lines)]
fn sse_observed_forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: crate::SseResponseObservationProcessing,
    cancellation: &ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let source_attempt = response.source_attempt_id();
    let sequence = crate::SseResponseSequence::after_head(0)?;
    let mut tap = processing.attach(
        response.head().headers(),
        source_attempt,
        sequence,
        cancellation.response_scope(),
    );
    // One response scope: this pump and downstream abandonment follow the
    // token the tap's observer was attached with.
    let response_cancellation = tap.cancellation().clone();
    let downstream_cancellation = response_cancellation.clone();
    response.select(crate::ForwardingResponseSelection::Sse);
    let (head, body) = response
        .into_parts()
        .map_err(|_| RuntimeError::InvalidInput)?;
    let shape = response_shape(
        head.status(),
        head.headers(),
        downstream_method,
        downstream_version,
    )?;
    let (commands, receiver) = tokio::sync::mpsc::channel(2);
    drop(tokio::spawn(async move {
        let mut source = crate::SseForwardingResponseSource::new(body);
        let mut sink = ActiveResponseSink::new(commands);
        let delivery_error_outcome = || {
            if response_cancellation.is_cancelled() {
                crate::SseResponseDeliveryOutcome::Cancelled
            } else {
                crate::SseResponseDeliveryOutcome::Failed
            }
        };
        // Until the source itself reaches EOF, a downstream publication
        // failure abandons source consumption rather than proving a clean
        // upstream terminal.
        let mut source_outcome = crate::SseResponseSourceOutcome::PolicyCancelled;
        let mut delivery_outcome = crate::SseResponseDeliveryOutcome::Delivered;
        loop {
            let next = tokio::select! {
                biased;
                () = response_cancellation.cancelled() => {
                    source_outcome = crate::SseResponseSourceOutcome::PolicyCancelled;
                    delivery_outcome = crate::SseResponseDeliveryOutcome::Cancelled;
                    break;
                }
                next = source.next_chunk(usize::MAX) => next,
            };
            match next {
                Ok(Some(bytes)) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let bytes = Bytes::from(bytes);
                    let (signal, publication) =
                        crate::response_observation::passive_response_publication();
                    tap.try_chunk(bytes.clone(), publication);
                    let published = until_response_cancelled(
                        &response_cancellation,
                        sink.publish_passive(&bytes, signal, &response_cancellation),
                    )
                    .await;
                    if !matches!(published, Some(Ok(()))) {
                        delivery_outcome = delivery_error_outcome();
                        break;
                    }
                }
                Ok(None) => {
                    let Some(trailers) =
                        until_response_cancelled(&response_cancellation, source.finish()).await
                    else {
                        delivery_outcome = crate::SseResponseDeliveryOutcome::Cancelled;
                        break;
                    };
                    if let Ok(trailers) = trailers {
                        tap.source_complete(crate::SseResponseSourceOutcome::Complete);
                        let finished = until_response_cancelled(
                            &response_cancellation,
                            crate::SseResponseSink::finish(&mut sink, trailers),
                        )
                        .await;
                        if !matches!(finished, Some(Ok(()))) {
                            delivery_outcome = delivery_error_outcome();
                        }
                    } else {
                        source_outcome = crate::SseResponseSourceOutcome::TransportFailure;
                        tap.source_complete(source_outcome);
                        delivery_outcome = crate::SseResponseDeliveryOutcome::Failed;
                    }
                    break;
                }
                Err(_) => {
                    source_outcome = crate::SseResponseSourceOutcome::TransportFailure;
                    tap.source_complete(source_outcome);
                    delivery_outcome = crate::SseResponseDeliveryOutcome::Failed;
                    break;
                }
            }
        }
        tap.source_complete(source_outcome);
        tap.delivery_complete(delivery_outcome);
        if delivery_outcome == crate::SseResponseDeliveryOutcome::Delivered {
            if let Some(mut delivery) = source.take_final_delivery() {
                delivery.delivered();
            }
        } else {
            source.fail_delivery();
            sink.try_fail(RuntimeError::ServiceFailure);
        }
    }));
    Ok(passive_response_from_commands(
        shape,
        receiver,
        opaque_owner,
        downstream_version,
        downstream_cancellation,
    ))
}

fn passive_response_from_commands(
    shape: ResponseShape,
    receiver: tokio::sync::mpsc::Receiver<ActiveResponseCommand>,
    opaque_owner: OpaqueResponseOwner,
    downstream_version: HttpVersion,
    cancellation: ForwardingCancellation,
) -> Response<DownstreamResponseBody> {
    let body_publication = DownstreamBodyPublication::new(downstream_version != HttpVersion::Http2);
    let mut response = processed_response(
        shape,
        ResponseSource::Active(ActiveResponseSource {
            commands: receiver,
            end: None,
            completed: false,
            body_publication: body_publication.clone(),
            cancellation,
        }),
        Some(opaque_owner),
        cancellation_for(downstream_version),
    );
    response
        .extensions_mut()
        .insert(body_publication.hyper_extension());
    response
}

// A stopped downstream leaves publication or end acknowledgement pending.
// Keep each passive-pump wait interruptible by the response's existing scope.
// Cancellation is polled first: once the response is cancelled the pump stops
// handing data to the client instead of taking one more ready step. Passive
// observers use the opposite priority (`cancellation::until_cancelled`).
async fn until_response_cancelled<T>(
    cancellation: &ForwardingCancellation,
    step: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => None,
        output = step => Some(output),
    }
}

#[allow(clippy::too_many_arguments)]
async fn finite_processed_forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: HttpResponseProcessing,
    clock: Arc<dyn Clock>,
    source_cancellation: ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let eligibility = processing
        .check_forwarding_eligibility(response.head(), downstream_method.as_str() == "HEAD");
    let eligibility = match eligibility {
        Ok(eligibility) => eligibility,
        Err(error) => {
            return match processing.action_for_eligibility(error) {
                crate::HttpResponseFailureAction::Continue => {
                    forwarded_response(
                        response,
                        opaque_owner,
                        downstream_method,
                        downstream_version,
                    )
                    .await
                }
                crate::HttpResponseFailureAction::Deny => Err(RuntimeError::RequestRejected),
                crate::HttpResponseFailureAction::Error => Err(
                    if error == crate::HttpResponseEligibilityError::DeclaredOversize {
                        RuntimeError::LimitExceeded
                    } else {
                        RuntimeError::ServiceFailure
                    },
                ),
            };
        }
    };
    let admitted = match processing.try_admit() {
        Ok(permit) => permit,
        Err(error) => {
            return match processing.admission_action(error) {
                crate::HttpResponseFailureAction::Continue => {
                    forwarded_response(
                        response,
                        opaque_owner,
                        downstream_method,
                        downstream_version,
                    )
                    .await
                }
                crate::HttpResponseFailureAction::Deny => Err(RuntimeError::RequestRejected),
                crate::HttpResponseFailureAction::Error => Err(map_response_gate_error(Err(error))),
            };
        }
    };
    response.select(crate::ForwardingResponseSelection::Finite);
    let crate::response_processing::HttpResponseProcessingParts {
        gate,
        observation,
        fence,
    } = processing.into_parts();
    let source_attempt = response.source_attempt_id();
    let (_, body) = response
        .into_parts_for_finite_processing()
        .map_err(|_| RuntimeError::InvalidInput)?;
    let (response_tx, response_rx) = tokio::sync::oneshot::channel();
    let downstream_method = downstream_method.clone();
    // Response-source cancellation and held-head cancellation have different
    // lifetimes. The forwarding body still owns its source capability; the
    // gate capability remains live after that source reaches its normal terminal
    // while preserving the exchange's linked identity lifetime.
    // Dropping this preparation future is the sole owner-side cancellation of
    // the independently held response gate.
    let gate_cancellation = source_cancellation.response_scope();
    let mut preparation_cancellation =
        ResponsePreparationCancellation::new(gate_cancellation.clone());
    // Task-local stream state belongs to this dispatch task, not the publisher.
    let stream_cancellation = cancellation_for(downstream_version);
    drop(tokio::spawn(async move {
        let source = Box::new(ForwardingGateSource {
            body,
            delivery: None,
        });
        let mut sink = ProcessedResponseSink {
            response: Some(response_tx),
            opaque_owner: Some(opaque_owner),
            downstream_method,
            downstream_version,
            stream_cancellation,
        };
        let mut observation = observation;
        let result = gate
            .process_admitted(
                eligibility,
                source_attempt,
                downstream_version,
                source,
                clock,
                Arc::new(gate_cancellation),
                fence,
                observation
                    .as_deref_mut()
                    .map(|value| value as &mut dyn HttpResponseObservation),
                &mut sink,
                Some(admitted),
            )
            .await;
        if let Some(response) = sink.response.take() {
            let _ = response.send(Err(map_response_gate_error(result)));
        }
    }));
    let response = response_rx
        .await
        .map_err(|_| RuntimeError::ServiceFailure)?;
    preparation_cancellation.disarm();
    response
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn stream_processed_forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: crate::StreamResponseProcessing,
    independent: Option<crate::StreamResponseObservationProcessing>,
    cancellation: ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let selected = stream_content_type(response.head().headers(), processing.profile());
    let Ok(selected) = selected else {
        return streaming_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            processing.on_failure(),
        )
        .await;
    };
    if !selected {
        return streaming_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            processing.on_failure(),
        )
        .await;
    }
    let failure_action = processing.on_failure();
    let capacity_action = processing.capacity_failure_action();
    let response_cancellation = cancellation.response_scope();
    let downstream_cancellation = response_cancellation.clone();
    let source_attempt = response.source_attempt_id();
    let processing = processing.bind_source(source_attempt);
    let independent = independent.map(|observation| observation.bind_source(source_attempt));
    let Ok(mut parts) = processing.into_parts(
        response.head().headers(),
        response_cancellation,
        source_attempt,
    ) else {
        return active_stream_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            failure_action,
            independent,
            &cancellation,
        )
        .await;
    };
    if parts.relay.try_admit().is_err() {
        if capacity_action == crate::StreamResponseFailureAction::Continue {
            parts.relay.notify_capacity_skipped();
        }
        return active_stream_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            capacity_action,
            independent,
            &cancellation,
        )
        .await;
    }
    if let Some(observation) = independent {
        parts.attach_independent_observation(observation);
    }
    // Every fallible activation step passed: the relay owns this attempt.
    response.select(crate::ForwardingResponseSelection::Stream);
    let (head, body) = response
        .into_parts()
        .map_err(|_| RuntimeError::InvalidInput)?;
    let shape = active_stream_response_shape(
        head.status(),
        head.headers(),
        downstream_method,
        downstream_version,
    )?;
    let (commands, receiver) = tokio::sync::mpsc::channel(2);
    drop(tokio::spawn(async move {
        let mut source = crate::ForwardingStreamResponseSource::new(body);
        let mut sink = ActiveResponseSink::new(commands);
        let mut observation = parts.observation;
        let result = parts
            .relay
            .run(
                &mut source,
                &mut sink,
                observation
                    .as_deref_mut()
                    .map(|value| value as &mut dyn crate::StreamResponseObservation),
            )
            .await;
        match result {
            Ok(_) => {
                if let Some(mut delivery) = source.take_final_delivery() {
                    delivery.delivered();
                }
            }
            Err(error) if error.kind() == crate::StreamResponseRelayErrorKind::Cancelled => {}
            Err(_) => source.fail_delivery(),
        }
    }));
    let body_publication = DownstreamBodyPublication::new(downstream_version != HttpVersion::Http2);
    let mut response = processed_response(
        shape,
        ResponseSource::Active(ActiveResponseSource {
            commands: receiver,
            end: None,
            completed: false,
            body_publication: body_publication.clone(),
            cancellation: downstream_cancellation,
        }),
        Some(opaque_owner),
        cancellation_for(downstream_version),
    );
    response
        .extensions_mut()
        .insert(body_publication.hyper_extension());
    Ok(response)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn sse_processed_forwarded_response(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    processing: crate::SseResponseProcessing,
    independent: Option<crate::SseResponseObservationProcessing>,
    cancellation: ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let selected = exact_media_type(response.head().headers(), b"text/event-stream");
    let Ok(selected) = selected else {
        return sse_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            processing.on_failure(),
        )
        .await;
    };
    if !selected {
        return sse_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            processing.on_failure(),
        )
        .await;
    }
    let source_attempt = response.source_attempt_id();
    let processing = processing.bind_source(source_attempt);
    let independent = independent.map(|observation| observation.bind_source(source_attempt));
    if !identity_entity_coding(response.head().headers()) {
        return active_sse_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            processing.on_failure(),
            independent,
            &cancellation,
        )
        .await;
    }
    let capacity_action = processing.capacity_failure_action();
    let response_cancellation = cancellation.response_scope();
    let downstream_cancellation = response_cancellation.clone();
    let mut parts = processing.into_parts(response_cancellation, source_attempt);
    if parts.relay.try_admit().is_err() {
        if capacity_action == crate::SseResponseFailureAction::Continue {
            parts.relay.notify_capacity_skipped();
        }
        return active_sse_selection_failure(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            capacity_action,
            independent,
            &cancellation,
        )
        .await;
    }
    if let Some(observation) = independent {
        parts.attach_independent_observation(observation);
    }
    response.select(crate::ForwardingResponseSelection::Sse);
    let (head, body) = response
        .into_parts()
        .map_err(|_| RuntimeError::InvalidInput)?;
    let shape = active_stream_response_shape(
        head.status(),
        head.headers(),
        downstream_method,
        downstream_version,
    )?;
    let (commands, receiver) = tokio::sync::mpsc::channel(2);
    drop(tokio::spawn(async move {
        let mut source = crate::SseForwardingResponseSource::new(body);
        let mut sink = ActiveResponseSink::new(commands);
        let mut observation = parts.observation;
        let result = parts
            .relay
            .run(
                &mut source,
                &mut sink,
                observation
                    .as_deref_mut()
                    .map(|value| value as &mut dyn crate::SseResponseObservation),
            )
            .await;
        match result {
            Ok(_) => {
                if let Some(mut delivery) = source.take_final_delivery() {
                    delivery.delivered();
                }
            }
            Err(error) if error.kind() == crate::SseResponseRelayErrorKind::Cancelled => {}
            Err(_) => source.fail_delivery(),
        }
    }));
    let body_publication = DownstreamBodyPublication::new(downstream_version != HttpVersion::Http2);
    let mut response = processed_response(
        shape,
        ResponseSource::Active(ActiveResponseSource {
            commands: receiver,
            end: None,
            completed: false,
            body_publication: body_publication.clone(),
            cancellation: downstream_cancellation,
        }),
        Some(opaque_owner),
        cancellation_for(downstream_version),
    );
    response
        .extensions_mut()
        .insert(body_publication.hyper_extension());
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn active_stream_selection_failure(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    action: crate::StreamResponseFailureAction,
    observation: Option<crate::StreamResponseObservationProcessing>,
    cancellation: &ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    if action == crate::StreamResponseFailureAction::Continue
        && let Some(observation) = observation
    {
        return stream_observed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            observation,
            cancellation,
        );
    }
    streaming_selection_failure(
        response,
        opaque_owner,
        downstream_method,
        downstream_version,
        action,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn active_sse_selection_failure(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    action: crate::SseResponseFailureAction,
    observation: Option<crate::SseResponseObservationProcessing>,
    cancellation: &ForwardingCancellation,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    if action == crate::SseResponseFailureAction::Continue
        && let Some(observation) = observation
    {
        return sse_observed_forwarded_response(
            response,
            opaque_owner,
            downstream_method,
            downstream_version,
            observation,
            cancellation,
        );
    }
    sse_selection_failure(
        response,
        opaque_owner,
        downstream_method,
        downstream_version,
        action,
    )
    .await
}

async fn streaming_selection_failure(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    action: crate::StreamResponseFailureAction,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    match action {
        crate::StreamResponseFailureAction::Continue => {
            forwarded_response(
                response,
                opaque_owner,
                downstream_method,
                downstream_version,
            )
            .await
        }
        crate::StreamResponseFailureAction::Deny => Err(RuntimeError::RequestRejected),
        crate::StreamResponseFailureAction::Error => Err(RuntimeError::ServiceFailure),
    }
}

async fn sse_selection_failure(
    response: ForwardingResponse,
    opaque_owner: OpaqueResponseOwner,
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
    action: crate::SseResponseFailureAction,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    match action {
        crate::SseResponseFailureAction::Continue => {
            forwarded_response(
                response,
                opaque_owner,
                downstream_method,
                downstream_version,
            )
            .await
        }
        crate::SseResponseFailureAction::Deny => Err(RuntimeError::RequestRejected),
        crate::SseResponseFailureAction::Error => Err(RuntimeError::ServiceFailure),
    }
}

pub(crate) fn stream_content_type(
    headers: &[HeaderField],
    profile: crate::StreamFramingProfile,
) -> Result<bool, ()> {
    let expected = match profile {
        crate::StreamFramingProfile::Connect => b"application/connect".as_slice(),
        crate::StreamFramingProfile::Grpc => b"application/grpc".as_slice(),
    };
    let value = unique_header(headers, b"content-type")?;
    let Some(value) = value else {
        return Ok(false);
    };
    let base = trim_ascii(value.split(|byte| *byte == b';').next().unwrap_or_default());
    Ok(base.eq_ignore_ascii_case(expected)
        || (base.len() > expected.len()
            && base[..expected.len()].eq_ignore_ascii_case(expected)
            && base[expected.len()] == b'+'))
}

fn exact_media_type(headers: &[HeaderField], expected: &[u8]) -> Result<bool, ()> {
    let value = unique_header(headers, b"content-type")?;
    let Some(value) = value else {
        return Ok(false);
    };
    let base = trim_ascii(value.split(|byte| *byte == b';').next().unwrap_or_default());
    Ok(base.eq_ignore_ascii_case(expected))
}

fn unique_header<'a>(headers: &'a [HeaderField], name: &[u8]) -> Result<Option<&'a [u8]>, ()> {
    let mut values = headers
        .iter()
        .filter(|field| field.name().as_str().as_bytes().eq_ignore_ascii_case(name))
        .map(|field| field.value().as_bytes());
    match (values.next(), values.next()) {
        (None, None) => Ok(None),
        (Some(value), None) if !value.contains(&b',') => Ok(Some(value)),
        _ => Err(()),
    }
}

fn identity_entity_coding(headers: &[HeaderField]) -> bool {
    unique_header(headers, b"content-encoding").is_ok_and(|value| {
        value.is_none_or(|value| trim_ascii(value).eq_ignore_ascii_case(b"identity"))
    })
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

fn map_response_gate_error(
    result: Result<HttpResponseGateReport, HttpResponseGateError>,
) -> RuntimeError {
    match result {
        Ok(HttpResponseGateReport::Denied) | Err(HttpResponseGateError::Cancelled) => {
            RuntimeError::RequestRejected
        }
        Err(HttpResponseGateError::AtCapacity) => {
            RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::GlobalCapacityExceeded)
        }
        Err(HttpResponseGateError::QuotaSubjectAtCapacity) => RuntimeError::BodyStorageCharge(
            crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
        ),
        Err(HttpResponseGateError::Oversize) => RuntimeError::LimitExceeded,
        Ok(HttpResponseGateReport::Published { .. }) | Err(_) => RuntimeError::ServiceFailure,
    }
}

struct ForwardingGateSource {
    body: ForwardingResponseBody,
    delivery: Option<ForwardingResponseFinalDisposition>,
}

impl Drop for ForwardingGateSource {
    fn drop(&mut self) {
        // A gate that never published this source selects a local response;
        // the exchange terminal is reported by that response, not by the
        // abandoned upstream body.
        self.body.relinquish_delivery_observation();
    }
}

impl HttpResponseSource for ForwardingGateSource {
    fn poll_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<HttpResponseSourceChunk>, HttpResponseSourceError>> {
        match self.body.poll_data(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(chunk))) => {
                Poll::Ready(Ok(Some(HttpResponseSourceChunk::forwarded(chunk))))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(None)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(HttpResponseSourceError::Transport)),
        }
    }

    fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Vec<HeaderField>, HttpResponseSourceError>> {
        match self.body.poll_complete_for_response_gate(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok((trailers, delivery))) => {
                self.delivery = Some(delivery);
                Poll::Ready(Ok(trailers))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(HttpResponseSourceError::Malformed)),
        }
    }

    fn delivery_complete(&mut self, completion: crate::ForwardingDeliveryCompletion) {
        self.body.observe_selected_delivery(completion);
        let outcome = completion.outcome();
        if let Some(delivery) = self.delivery.as_mut() {
            match outcome {
                crate::ForwardingDeliveryOutcome::Delivered => delivery.delivered(),
                crate::ForwardingDeliveryOutcome::DeliveryFailed => delivery.failed(),
                crate::ForwardingDeliveryOutcome::DownstreamCancelled => {}
            }
        } else if outcome == crate::ForwardingDeliveryOutcome::DeliveryFailed {
            self.body.fail_delivery();
        }
        self.delivery.take();
    }
}

struct ProcessedResponseSink {
    response: Option<
        tokio::sync::oneshot::Sender<Result<Response<DownstreamResponseBody>, RuntimeError>>,
    >,
    opaque_owner: Option<OpaqueResponseOwner>,
    downstream_method: HttpMethod,
    downstream_version: HttpVersion,
    stream_cancellation: Option<H2StreamCancellation>,
}

#[derive(Clone, Copy)]
struct SyntheticResponseConnection(crate::HttpUnitConnectionDisposition);

pub(crate) fn take_synthetic_response_connection(
    response: &mut Response<DownstreamResponseBody>,
) -> Option<crate::HttpUnitConnectionDisposition> {
    response
        .extensions_mut()
        .remove::<SyntheticResponseConnection>()
        .map(|connection| connection.0)
}

fn attach_synthetic_response_connection(
    response: &mut Response<DownstreamResponseBody>,
    connection: Option<crate::HttpUnitConnectionDisposition>,
) {
    if let Some(connection) = connection {
        response
            .extensions_mut()
            .insert(SyntheticResponseConnection(connection));
    }
}

struct ResponsePreparationCancellation(Option<ForwardingCancellation>);

impl ResponsePreparationCancellation {
    fn new(cancellation: ForwardingCancellation) -> Self {
        Self(Some(cancellation))
    }

    fn disarm(&mut self) {
        self.0.take();
    }
}

impl Drop for ResponsePreparationCancellation {
    fn drop(&mut self) {
        if let Some(cancellation) = self.0.take() {
            cancellation.cancel();
        }
    }
}

impl ProcessedResponseSink {
    /// Capacity fallback owns only one 8 KiB DATA segment plus a bounded channel.
    /// The caller retains the selected body until transport completion. The last
    /// DATA and End are enqueued together so exact Content-Length cannot deadlock
    /// while the transport waits to confirm EOF before acknowledging final DATA.
    async fn publish_bounded(
        &mut self,
        publication: &HttpResponsePublication,
        output: HttpResponseOutput<'_>,
    ) -> Result<(), HttpResponseDeliveryError> {
        const CHUNK_BYTES: usize = 8 * 1024;
        let shape = response_shape(
            output.head().status(),
            output.head().headers(),
            &self.downstream_method,
            self.downstream_version,
        )
        .map_err(|_| HttpResponseDeliveryError::Failed)?;
        let trailers =
            trailer_lines(output.trailers()).map_err(|_| HttpResponseDeliveryError::Failed)?;
        let body_publication =
            DownstreamBodyPublication::new(self.downstream_version != HttpVersion::Http2);
        let (commands, receiver) = tokio::sync::mpsc::channel(1);
        let (completed, completion) = tokio::sync::oneshot::channel();
        let end_state = QueuedSegmentState::new(publication.downstream_first_byte(), completed);
        let mut end_lease = QueuedSegmentLease::new(end_state.clone());
        let empty_http1 = self.downstream_version != HttpVersion::Http2
            && output.content().is_empty()
            && trailers.is_empty();
        let mut response = if empty_http1 {
            body_publication.register_terminal(QueuedSegmentLease::new(end_state.clone()));
            processed_end_stream_response(shape, self.opaque_owner.take())
        } else {
            processed_response(
                shape,
                ResponseSource::Active(ActiveResponseSource {
                    commands: receiver,
                    end: None,
                    completed: false,
                    body_publication: body_publication.clone(),
                    cancellation: ForwardingCancellation::new(),
                }),
                self.opaque_owner.take(),
                self.stream_cancellation.clone(),
            )
        };
        response
            .extensions_mut()
            .insert(publication.hyper_response_extension());
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        drop(body_publication);
        attach_synthetic_response_connection(&mut response, output.connection());
        self.response
            .take()
            .ok_or(HttpResponseDeliveryError::Failed)?
            .send(Ok(response))
            .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
        let mut final_data = None;
        let mut chunks = output.content().chunks(CHUNK_BYTES).peekable();
        while let Some(chunk) = chunks.next() {
            let mut copy = Vec::new();
            copy.try_reserve_exact(chunk.len())
                .map_err(|_| HttpResponseDeliveryError::Failed)?;
            copy.extend_from_slice(chunk);
            let (consumed, delivered) = tokio::sync::oneshot::channel();
            let state = QueuedSegmentState::new(publication.downstream_first_byte(), consumed);
            let mut lease = QueuedSegmentLease::new(state.clone());
            commands
                .send(ActiveResponseCommand::Data {
                    content: Bytes::from(copy),
                    lease: QueuedSegmentLease::new(state),
                })
                .await
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
            if chunks.peek().is_some() {
                delivered
                    .await
                    .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
                lease.disarm();
            } else {
                final_data = Some((lease, delivered));
            }
        }
        if !empty_http1 {
            commands
                .send(ActiveResponseCommand::End {
                    trailers: (!trailers.is_empty()).then_some(trailers),
                    lease: QueuedSegmentLease::new(end_state),
                })
                .await
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
        }
        if let Some((mut lease, delivered)) = final_data {
            delivered
                .await
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
            lease.disarm();
        }
        completion
            .await
            .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
        end_lease.disarm();
        Ok(())
    }
}

fn prepare_processed_queue(
    publication: &HttpResponsePublication,
    output: &HttpResponseOutput<'_>,
) -> Result<(Vec<u8>, Option<crate::payload_budget::PayloadCharge>), HttpResponseDeliveryError> {
    let queued_bytes = output
        .trailers()
        .iter()
        .try_fold(output.content().len(), |total, field| {
            total
                .checked_add(field.name().as_str().len())?
                .checked_add(field.value().as_bytes().len())
        })
        .ok_or(HttpResponseDeliveryError::Failed)?;
    let charge = (queued_bytes != 0)
        .then(|| publication.charge_queued(queued_bytes))
        .transpose()
        .map_err(|error| {
            HttpResponseDeliveryError::Capacity(match error {
                RuntimeError::BodyStorageCharge(cause) => cause,
                _ => crate::BodyStorageChargeError::Unavailable,
            })
        })?;
    let mut content = Vec::new();
    content
        .try_reserve_exact(output.content().len())
        .map_err(|_| {
            HttpResponseDeliveryError::Capacity(crate::BodyStorageChargeError::Unavailable)
        })?;
    content.extend_from_slice(output.content());
    Ok((content, charge))
}

impl HttpResponseSink for ProcessedResponseSink {
    fn publish<'a>(
        &'a mut self,
        publication: &'a HttpResponsePublication,
        output: HttpResponseOutput<'a>,
    ) -> crate::BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
        Box::pin(async move {
            let shape = response_shape(
                output.head().status(),
                output.head().headers(),
                &self.downstream_method,
                self.downstream_version,
            )
            .map_err(|_| HttpResponseDeliveryError::Failed)?;
            if shape.suppresses_body && !output.content().is_empty() {
                return Err(HttpResponseDeliveryError::Failed);
            }
            let (queued_content, queue_charge) = match prepare_processed_queue(publication, &output)
            {
                Ok(queue) => queue,
                Err(HttpResponseDeliveryError::Capacity(_)) if publication.capacity_fallback() => {
                    return self.publish_bounded(publication, output).await;
                }
                Err(error) => return Err(error),
            };
            let trailers =
                trailer_lines(output.trailers()).map_err(|_| HttpResponseDeliveryError::Failed)?;
            let (delivery, delivered) = tokio::sync::oneshot::channel();
            let body_publication =
                DownstreamBodyPublication::new(self.downstream_version != HttpVersion::Http2);
            if shape.version != Version::HTTP_2
                && (shape.suppresses_body || (queued_content.is_empty() && trailers.is_empty()))
            {
                body_publication.register_terminal(QueuedSegmentLease::new(
                    QueuedSegmentState::new(publication.downstream_first_byte(), delivery),
                ));
                let mut response = processed_end_stream_response(shape, self.opaque_owner.take());
                response
                    .extensions_mut()
                    .insert(publication.hyper_response_extension());
                response
                    .extensions_mut()
                    .insert(body_publication.hyper_extension());
                drop(body_publication);
                attach_synthetic_response_connection(&mut response, output.connection());
                self.response
                    .take()
                    .ok_or(HttpResponseDeliveryError::Failed)?
                    .send(Ok(response))
                    .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
                return delivered
                    .await
                    .map_err(|_| HttpResponseDeliveryError::Cancelled);
            }
            let (source, mut guard) = ProcessedSource::new(
                queued_content,
                trailers,
                queue_charge,
                publication.downstream_first_byte(),
                delivery,
                body_publication.clone(),
            );
            let source = ResponseSource::Processed(source);
            let mut response = processed_response(
                shape,
                source,
                self.opaque_owner.take(),
                self.stream_cancellation.clone(),
            );
            response
                .extensions_mut()
                .insert(publication.hyper_response_extension());
            response
                .extensions_mut()
                .insert(body_publication.hyper_extension());
            drop(body_publication);
            attach_synthetic_response_connection(&mut response, output.connection());
            self.response
                .take()
                .ok_or(HttpResponseDeliveryError::Failed)?
                .send(Ok(response))
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
            delivered
                .await
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
            guard.armed = false;
            Ok(())
        })
    }

    fn publish_original<'a>(
        &'a mut self,
        publication: &'a HttpResponsePublication,
        response: HttpResponseOriginal,
    ) -> crate::BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
        Box::pin(async move {
            if response.is_cancelled() {
                return Err(HttpResponseDeliveryError::Cancelled);
            }
            if response.head().version() != self.downstream_version {
                return Err(HttpResponseDeliveryError::Failed);
            }
            let shape = response_shape(
                response.head().status(),
                response.head().headers(),
                &self.downstream_method,
                self.downstream_version,
            )
            .map_err(|_| HttpResponseDeliveryError::Failed)?;
            let (delivery, delivered) = tokio::sync::oneshot::channel();
            let body_publication =
                DownstreamBodyPublication::new(self.downstream_version != HttpVersion::Http2);
            let original = Arc::new(Mutex::new(Some(response)));
            let cancelled = ForwardingCancellation::new();
            let _original_guard = OriginalPublicationGuard {
                response: Arc::clone(&original),
                cancelled: cancelled.clone(),
            };
            let source = ResponseSource::Original(Box::new(OriginalSource {
                response: original,
                cancelled,
                terminal_registered: false,
                publication: publication.downstream_first_byte(),
                delivery: Some(delivery),
                body_publication: body_publication.clone(),
                transport: OriginalTransportState::default(),
            }));
            let mut response = processed_response(
                shape,
                source,
                self.opaque_owner.take(),
                self.stream_cancellation.clone(),
            );
            response
                .extensions_mut()
                .insert(publication.hyper_response_extension());
            response
                .extensions_mut()
                .insert(body_publication.hyper_extension());
            drop(body_publication);
            self.response
                .take()
                .ok_or(HttpResponseDeliveryError::Failed)?
                .send(Ok(response))
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?;
            delivered
                .await
                .map_err(|_| HttpResponseDeliveryError::Cancelled)?
        })
    }
}

fn processed_end_stream_response(
    shape: ResponseShape,
    opaque_owner: Option<OpaqueResponseOwner>,
) -> Response<DownstreamResponseBody> {
    let mut response = Response::new(DownstreamResponseBody::empty_with_owner(opaque_owner));
    *response.status_mut() = shape.status;
    *response.version_mut() = shape.version;
    *response.headers_mut() = shape.headers;
    response
}

fn processed_response(
    shape: ResponseShape,
    source: ResponseSource,
    opaque_owner: Option<OpaqueResponseOwner>,
    cancellation: Option<H2StreamCancellation>,
) -> Response<DownstreamResponseBody> {
    let supports_trailers = shape.version == Version::HTTP_2
        || (!shape.suppresses_body
            && shape.version == Version::HTTP_11
            && shape.h1_content_length.is_none());
    let h1_content_length = (!shape.suppresses_body)
        .then_some(shape.h1_content_length)
        .flatten();
    let mut response = Response::new(DownstreamResponseBody::streaming(
        source,
        supports_trailers,
        shape.version != Version::HTTP_2,
        h1_content_length,
        cancellation,
        opaque_owner,
    ));
    *response.status_mut() = shape.status;
    *response.version_mut() = shape.version;
    *response.headers_mut() = shape.headers;
    response
}

pub(crate) fn empty_response(
    status: StatusCode,
    downstream_version: HttpVersion,
) -> Response<DownstreamResponseBody> {
    let mut response = Response::new(DownstreamResponseBody::empty());
    *response.status_mut() = status;
    *response.version_mut() = match downstream_version {
        HttpVersion::Http10 => Version::HTTP_10,
        HttpVersion::Http11 => Version::HTTP_11,
        HttpVersion::Http2 => Version::HTTP_2,
    };
    response
}

/// The HTTP/1 driver owns the timer through final flush. On HTTP/2 wait
/// for the DATA publication before returning EOF so flow control and a stalled
/// socket remain covered by the individual stream's write timer.
pub(crate) fn origin_response(
    local: crate::OriginServiceResponse,
    version: HttpVersion,
    head: bool,
) -> Option<Response<DownstreamResponseBody>> {
    if !(200..=599).contains(&local.status)
        || local.body.len() > 4 * 1024 * 1024
        || local.headers.len() > 32
    {
        return None;
    }
    let status = StatusCode::from_u16(local.status).ok()?;
    let mut response = empty_response(status, version);
    let mut bytes = 0;
    for (name, value) in local.headers {
        bytes += name.len() + value.len();
        let name = http::HeaderName::from_bytes(name.as_bytes()).ok()?;
        if bytes > 8192
            || matches!(
                name.as_str(),
                "connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "upgrade"
                    | "keep-alive"
                    | "proxy-connection"
                    | "trailer"
                    | "te"
            )
        {
            return None;
        }
        response
            .headers_mut()
            .append(name, HeaderValue::from_str(value).ok()?);
    }
    let h1 = version != HttpVersion::Http2;
    let send_content = !head && !local.body.is_empty() && !matches!(local.status, 204 | 205 | 304);
    let mut completion = None;
    if h1 || send_content {
        let publication = DownstreamBodyPublication::new(h1);
        let (sent, done) = tokio::sync::oneshot::channel();
        let lease = QueuedSegmentLease::new(QueuedSegmentState::new(
            DownstreamFirstByte::new(Arc::new(|| {})),
            sent,
        ));
        if h1 {
            publication.register_terminal(lease);
            completion = Some(done);
            if send_content {
                let length = local.body.len() as u64;
                response
                    .headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from(length));
                *response.body_mut() = DownstreamResponseBody::streaming(
                    ResponseSource::Fixed(Some(Bytes::from(local.body))),
                    false,
                    true,
                    Some(length),
                    None,
                    None,
                );
            }
        } else {
            let data = DownstreamBodyChunk::Processed {
                content: Bytes::from(local.body),
                acknowledgement: Some(publication.register_data(lease)),
            };
            *response.body_mut() = DownstreamResponseBody::streaming(
                ResponseSource::OriginH2 {
                    data: Some(data),
                    sent: done,
                },
                false,
                false,
                None,
                None,
                None,
            );
        }
        response
            .extensions_mut()
            .insert(publication.hyper_extension());
    }
    crate::origin_service::start_write(completion, local.owner);
    Some(response)
}

pub(crate) fn fixed_response(
    status: StatusCode,
    downstream_version: HttpVersion,
    content_type: &'static str,
    body: &'static [u8],
) -> Response<DownstreamResponseBody> {
    let version = match downstream_version {
        HttpVersion::Http10 => Version::HTTP_10,
        HttpVersion::Http11 => Version::HTTP_11,
        HttpVersion::Http2 => Version::HTTP_2,
    };
    let mut response = Response::new(DownstreamResponseBody::streaming(
        ResponseSource::Fixed(Some(Bytes::from_static(body))),
        false,
        version != Version::HTTP_2,
        (version != Version::HTTP_2)
            .then_some(u64::try_from(body.len()).expect("fixed response body length fits in u64")),
        None,
        None,
    ));
    *response.status_mut() = status;
    *response.version_mut() = version;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).expect("fixed body length is an integer"),
    );
    response
}

fn cancellation_for(version: HttpVersion) -> Option<H2StreamCancellation> {
    (version == HttpVersion::Http2)
        .then(H2StreamCancellation::current)
        .flatten()
}

fn response_shape(
    status: u16,
    fields: &[HeaderField],
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
) -> Result<ResponseShape, RuntimeError> {
    let status = StatusCode::from_u16(status).map_err(|_| RuntimeError::InvalidInput)?;
    let mut headers = concrete_headers(fields).map_err(|error| header_error(&error))?;
    let is_h1 = downstream_version != HttpVersion::Http2;
    let no_content = status == StatusCode::NO_CONTENT;
    let reset_content = status == StatusCode::RESET_CONTENT;
    let content_length = single_content_length(&headers).map_err(|_| RuntimeError::InvalidInput)?;
    let h1_content_length = if is_h1 && !no_content && !reset_content {
        content_length
    } else {
        None
    };
    if no_content {
        headers.remove(CONTENT_LENGTH);
    } else if reset_content {
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    if is_h1 {
        headers.remove(TRAILER);
    }
    Ok(ResponseShape {
        status,
        version: match downstream_version {
            HttpVersion::Http10 => Version::HTTP_10,
            HttpVersion::Http11 => Version::HTTP_11,
            HttpVersion::Http2 => Version::HTTP_2,
        },
        headers,
        suppresses_body: downstream_method.as_str() == "HEAD"
            || no_content
            || reset_content
            || status == StatusCode::NOT_MODIFIED,
        h1_content_length,
    })
}

fn active_stream_response_shape(
    status: u16,
    fields: &[HeaderField],
    downstream_method: &HttpMethod,
    downstream_version: HttpVersion,
) -> Result<ResponseShape, RuntimeError> {
    let mut shape = response_shape(status, fields, downstream_method, downstream_version)?;
    shape.headers.remove(CONTENT_LENGTH);
    for name in [
        "content-md5",
        "content-digest",
        "content-range",
        "digest",
        "etag",
        "repr-digest",
        "signature",
        "signature-input",
    ] {
        shape.headers.remove(name);
    }
    shape.h1_content_length = None;
    Ok(shape)
}

fn header_error(error: &crate::concrete_http::headers::HeaderAdapterError) -> RuntimeError {
    match error {
        crate::concrete_http::headers::HeaderAdapterError::Capacity => RuntimeError::LimitExceeded,
        _ => RuntimeError::InvalidInput,
    }
}

async fn finish_response(
    shape: ResponseShape,
    mut source: ResponseSource,
    mut opaque_owner: Option<OpaqueResponseOwner>,
    cancellation: Option<H2StreamCancellation>,
) -> Result<Response<DownstreamResponseBody>, RuntimeError> {
    let body = if shape.suppresses_body {
        drain_suppressed(&mut source, cancellation.as_ref()).await?;
        DownstreamResponseBody::empty_with_owner(opaque_owner.take())
    } else if shape.version != Version::HTTP_2 && shape.h1_content_length == Some(0) {
        complete_empty(&mut source, cancellation.as_ref()).await?;
        DownstreamResponseBody::empty_with_owner(opaque_owner.take())
    } else {
        let supports_trailers = shape.version == Version::HTTP_2
            || (shape.version == Version::HTTP_11 && shape.h1_content_length.is_none());
        DownstreamResponseBody::streaming(
            source,
            supports_trailers,
            shape.version != Version::HTTP_2,
            shape.h1_content_length,
            cancellation,
            opaque_owner,
        )
    };
    let mut response = Response::new(body);
    *response.status_mut() = shape.status;
    *response.version_mut() = shape.version;
    *response.headers_mut() = shape.headers;
    Ok(response)
}

async fn drain_suppressed(
    source: &mut ResponseSource,
    cancellation: Option<&H2StreamCancellation>,
) -> Result<(), RuntimeError> {
    loop {
        match poll_fn(|context| source.poll_data(context)).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(error) => return Err(cancel_failure(cancellation, error)),
        }
    }
    poll_fn(|context| source.poll_ordered_trailers(context))
        .await
        .map(|_| ())
        .map_err(|error| cancel_failure(cancellation, error))
}

async fn complete_empty(
    source: &mut ResponseSource,
    cancellation: Option<&H2StreamCancellation>,
) -> Result<(), RuntimeError> {
    match poll_fn(|context| source.poll_data(context)).await {
        Ok(None) => {}
        Ok(Some(_)) => return Err(cancel_failure(cancellation, RuntimeError::InvalidInput)),
        Err(error) => return Err(cancel_failure(cancellation, error)),
    }
    poll_fn(|context| source.poll_ordered_trailers(context))
        .await
        .map(|_| ())
        .map_err(|error| cancel_failure(cancellation, error))
}

fn cancel_failure(
    cancellation: Option<&H2StreamCancellation>,
    error: RuntimeError,
) -> RuntimeError {
    if let Some(cancellation) = cancellation {
        cancellation.cancel();
    }
    error
}

enum ResponseSource {
    Local(Box<RuntimeResponse>),
    Forwarded(Box<ForwardingResponseBody>),
    Fixed(Option<Bytes>),
    OriginH2 {
        data: Option<DownstreamBodyChunk>,
        sent: tokio::sync::oneshot::Receiver<()>,
    },
    Processed(ProcessedSource),
    Original(Box<OriginalSource>),
    Active(ActiveResponseSource),
    #[cfg(test)]
    Scripted(ScriptedSource),
}

impl ResponseSource {
    fn complete_ordinary_forwarding_delivery(&mut self, delivered: bool) {
        if let Self::Forwarded(body) = self {
            body.complete_ordinary_delivery(delivered);
        }
    }
}

struct OriginalSource {
    response: Arc<Mutex<Option<HttpResponseOriginal>>>,
    cancelled: ForwardingCancellation,
    terminal_registered: bool,
    publication: DownstreamFirstByte,
    delivery: Option<tokio::sync::oneshot::Sender<Result<(), HttpResponseDeliveryError>>>,
    body_publication: DownstreamBodyPublication,
    transport: OriginalTransportState,
}

struct OriginalPublicationGuard {
    response: Arc<Mutex<Option<HttpResponseOriginal>>>,
    cancelled: ForwardingCancellation,
}

impl Drop for OriginalPublicationGuard {
    fn drop(&mut self) {
        self.cancelled.cancel();
        let response = self
            .response
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut response) = response {
            response.delivery_complete(ForwardingDeliveryOutcome::DownstreamCancelled);
        }
    }
}

const ORIGINAL_TRANSPORT_ACTIVE: u8 = 0;
const ORIGINAL_TRANSPORT_CANCELLED: u8 = 1;
const ORIGINAL_TRANSPORT_FAILED: u8 = 2;

#[derive(Clone, Default)]
struct OriginalTransportState(Arc<AtomicU8>);

impl OriginalTransportState {
    fn record_negative(&self, started: bool) {
        if started {
            self.0.store(ORIGINAL_TRANSPORT_FAILED, Ordering::Release);
        } else {
            let _ = self.0.compare_exchange(
                ORIGINAL_TRANSPORT_ACTIVE,
                ORIGINAL_TRANSPORT_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    fn failure_outcome(&self) -> ForwardingDeliveryOutcome {
        if self.0.load(Ordering::Acquire) == ORIGINAL_TRANSPORT_FAILED {
            ForwardingDeliveryOutcome::DeliveryFailed
        } else {
            ForwardingDeliveryOutcome::DownstreamCancelled
        }
    }
}

impl OriginalSource {
    fn poll_published(&self, context: &Context<'_>) -> Poll<()> {
        self.publication.poll_written(context)
    }

    fn complete(&mut self, outcome: ForwardingDeliveryOutcome) {
        let response = self
            .response
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut response) = response {
            response.delivery_complete(outcome);
        }
        if let Some(delivery) = self.delivery.take() {
            let result = match outcome {
                ForwardingDeliveryOutcome::Delivered => Ok(()),
                ForwardingDeliveryOutcome::DeliveryFailed => Err(HttpResponseDeliveryError::Failed),
                ForwardingDeliveryOutcome::DownstreamCancelled => {
                    Err(HttpResponseDeliveryError::Cancelled)
                }
            };
            let _ = delivery.send(result);
        }
    }

    fn register_data(&self) -> DownstreamSegmentAck {
        let (completion, _completed) = tokio::sync::oneshot::channel();
        let transport = self.transport.clone();
        let state = QueuedSegmentState::new_with_negative_transport(
            DownstreamFirstByte::new(Arc::new(|| {})),
            completion,
            Some(Arc::new(move |started| {
                transport.record_negative(started);
            })),
        );
        self.body_publication
            .register_data(QueuedSegmentLease::new(state))
    }

    fn register_terminal(&mut self) {
        self.terminal_registered = true;
        let response = Arc::clone(&self.response);
        let cancelled = self.cancelled.clone();
        let delivery = self.delivery.take();
        let transport = self.transport.clone();
        let (completion, completed) = tokio::sync::oneshot::channel();
        let negative_transport = transport.clone();
        let state = QueuedSegmentState::new_with_negative_transport(
            DownstreamFirstByte::new(Arc::new(|| {})),
            completion,
            Some(Arc::new(move |started| {
                negative_transport.record_negative(started);
            })),
        );
        self.body_publication
            .register_terminal(QueuedSegmentLease::new(state));
        drop(tokio::spawn(async move {
            let completed = tokio::select! {
                biased;
                () = cancelled.cancelled() => false,
                result = completed => result.is_ok(),
            };
            let response = response
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if completed {
                if let Some(mut response) = response {
                    response.delivery_complete(ForwardingDeliveryOutcome::Delivered);
                }
                if let Some(delivery) = delivery {
                    let _ = delivery.send(Ok(()));
                }
            } else {
                let outcome = transport.failure_outcome();
                if let Some(mut response) = response {
                    response.delivery_complete(outcome);
                }
                if let Some(delivery) = delivery {
                    let error = match outcome {
                        ForwardingDeliveryOutcome::DeliveryFailed => {
                            HttpResponseDeliveryError::Failed
                        }
                        ForwardingDeliveryOutcome::Delivered
                        | ForwardingDeliveryOutcome::DownstreamCancelled => {
                            HttpResponseDeliveryError::Cancelled
                        }
                    };
                    let _ = delivery.send(Err(error));
                }
            }
        }));
    }
}

impl Drop for OriginalSource {
    fn drop(&mut self) {
        if !self.terminal_registered {
            self.complete(self.transport.failure_outcome());
        }
    }
}

// Bytes clones and transport chunks keep the allocation charge after the
// cancellable queue relinquishes its own reference.
struct ChargedProcessedContent {
    bytes: Vec<u8>,
    _charge: Option<Arc<crate::payload_budget::PayloadCharge>>,
}

impl AsRef<[u8]> for ChargedProcessedContent {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct ProcessedQueue {
    content: Option<Bytes>,
    trailers: Option<Vec<Vec<u8>>>,
    _charge: Option<Arc<crate::payload_budget::PayloadCharge>>,
}

// The publisher can be cancelled while Hyper retains an unpolled response.
// Revoke queued storage independently of the downstream body's lifetime.
struct ProcessedPublicationGuard {
    armed: bool,
    queued: Arc<Mutex<Option<ProcessedQueue>>>,
    cancelled: ForwardingCancellation,
}

impl Drop for ProcessedPublicationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.cancelled.cancel();
        let queued = self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(queued);
    }
}

struct ProcessedSource {
    queued: Arc<Mutex<Option<ProcessedQueue>>>,
    cancelled: ForwardingCancellation,
    publication: DownstreamFirstByte,
    delivery: Option<tokio::sync::oneshot::Sender<()>>,
    body_publication: DownstreamBodyPublication,
}

enum ActiveResponseCommand {
    Data {
        content: Bytes,
        lease: QueuedSegmentLease,
    },
    End {
        trailers: Option<Vec<Vec<u8>>>,
        lease: QueuedSegmentLease,
    },
    Fail(RuntimeError),
}

struct ActiveResponseSource {
    commands: tokio::sync::mpsc::Receiver<ActiveResponseCommand>,
    end: Option<(Option<Vec<Vec<u8>>>, QueuedSegmentLease)>,
    completed: bool,
    body_publication: DownstreamBodyPublication,
    cancellation: ForwardingCancellation,
}

impl ActiveResponseSource {
    fn poll_command(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<ActiveResponseCommand, RuntimeError>> {
        match self.commands.poll_recv(context) {
            Poll::Ready(Some(command)) => Poll::Ready(Ok(command)),
            Poll::Ready(None) => Poll::Ready(Err(RuntimeError::ServiceFailure)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_data(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<DownstreamBodyChunk>, RuntimeError>> {
        if self.end.is_some() || self.completed {
            return Poll::Ready(Ok(None));
        }
        match self.poll_command(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error) | Ok(ActiveResponseCommand::Fail(error))) => {
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(ActiveResponseCommand::Data { content, lease })) => {
                if !lease.state().is_deliverable() {
                    context.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let acknowledgement = self.body_publication.register_data(lease);
                Poll::Ready(Ok(Some(DownstreamBodyChunk::Processed {
                    content,
                    acknowledgement: Some(acknowledgement),
                })))
            }
            Poll::Ready(Ok(ActiveResponseCommand::End { trailers, lease })) => {
                if lease.state().is_deliverable() {
                    self.end = Some((trailers, lease));
                    Poll::Ready(Ok(None))
                } else {
                    context.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }

    fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<Vec<u8>>>, RuntimeError>> {
        if self.completed {
            return Poll::Ready(Ok(None));
        }
        if self.end.is_none() {
            match self.poll_command(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(ActiveResponseCommand::End { trailers, lease })) => {
                    if lease.state().is_deliverable() {
                        self.end = Some((trailers, lease));
                    } else {
                        context.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Ok(ActiveResponseCommand::Fail(error))) => {
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(ActiveResponseCommand::Data { .. })) => {
                    return Poll::Ready(Err(RuntimeError::ServiceFailure));
                }
            }
        }
        let (trailers, lease) = self
            .end
            .take()
            .expect("an active response end is retained until trailer publication");
        self.completed = true;
        self.body_publication.register_terminal(lease);
        Poll::Ready(Ok(trailers))
    }
}

impl Drop for ActiveResponseSource {
    fn drop(&mut self) {
        if !self.completed {
            self.cancellation.cancel();
        }
    }
}

struct ActiveResponseSink {
    commands: tokio::sync::mpsc::Sender<ActiveResponseCommand>,
    trailers: Option<Vec<HeaderField>>,
}

impl ActiveResponseSink {
    fn new(commands: tokio::sync::mpsc::Sender<ActiveResponseCommand>) -> Self {
        Self {
            commands,
            trailers: None,
        }
    }

    async fn publish(
        &mut self,
        content: &[u8],
        publication: DownstreamFirstByte,
    ) -> Result<(), RuntimeError> {
        if content.is_empty() {
            return Err(RuntimeError::InvalidInput);
        }
        let mut queued = Vec::new();
        queued
            .try_reserve_exact(content.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        queued.extend_from_slice(content);
        let (consumed, delivered) = tokio::sync::oneshot::channel();
        let state = QueuedSegmentState::new(publication, consumed);
        let mut lease = QueuedSegmentLease::new(state.clone());
        self.commands
            .send(ActiveResponseCommand::Data {
                content: Bytes::from(queued),
                lease: QueuedSegmentLease::new(state),
            })
            .await
            .map_err(|_| RuntimeError::RequestRejected)?;
        delivered.await.map_err(|_| RuntimeError::RequestRejected)?;
        lease.disarm();
        Ok(())
    }

    /// Enqueues one passive-observation source segment without waiting for its
    /// downstream transport acknowledgement. Waiting here would prevent the
    /// producer from publishing End, while an exact-length HTTP/1 body must
    /// observe that End before it can release its final DATA segment.
    async fn publish_passive(
        &mut self,
        content: &[u8],
        publication: crate::response_observation::PassiveResponsePublicationSignal,
        cancellation: &ForwardingCancellation,
    ) -> Result<(), RuntimeError> {
        if content.is_empty() {
            return Err(RuntimeError::InvalidInput);
        }
        let mut queued = Vec::new();
        queued
            .try_reserve_exact(content.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        queued.extend_from_slice(content);
        let (consumed, delivered) = tokio::sync::oneshot::channel();
        let state = QueuedSegmentState::new(publication.downstream_first_byte(), consumed);
        let lease = QueuedSegmentLease::new(state.clone());
        self.commands
            .send(ActiveResponseCommand::Data {
                content: Bytes::from(queued),
                lease: QueuedSegmentLease::new(state),
            })
            .await
            .map_err(|_| RuntimeError::RequestRejected)?;
        let cancellation = cancellation.clone();
        drop(tokio::spawn(async move {
            let mut lease = lease;
            let delivered = tokio::select! {
                biased;
                delivered = delivered => delivered.is_ok(),
                () = cancellation.cancelled() => false,
            };
            publication.finish(delivered);
            if delivered {
                lease.disarm();
            }
        }));
        Ok(())
    }

    async fn finish_with(
        &mut self,
        trailers: Option<Vec<HeaderField>>,
    ) -> Result<(), RuntimeError> {
        let trailers = trailers
            .as_deref()
            .map(trailer_lines)
            .transpose()?
            .filter(|lines| !lines.is_empty());
        let (consumed, delivered) = tokio::sync::oneshot::channel();
        let first_byte = DownstreamFirstByte::new(Arc::new(|| {}));
        let state = QueuedSegmentState::new(first_byte, consumed);
        let mut lease = QueuedSegmentLease::new(state.clone());
        self.commands
            .send(ActiveResponseCommand::End {
                trailers,
                lease: QueuedSegmentLease::new(state),
            })
            .await
            .map_err(|_| RuntimeError::RequestRejected)?;
        // The consumer lease cancels an abandoned End until transport claims
        // it. After that, only transport completion determines delivery.
        delivered.await.map_err(|_| RuntimeError::RequestRejected)?;
        lease.disarm();
        Ok(())
    }

    fn try_fail(&self, error: RuntimeError) {
        let _ = self.commands.try_send(ActiveResponseCommand::Fail(error));
    }
}

impl crate::StreamResponseSink for ActiveResponseSink {
    fn publish_envelope<'a>(
        &'a mut self,
        envelope: &'a [u8],
        publication: crate::StreamResponseEnvelopePublication,
    ) -> crate::BoxFuture<'a, Result<(), RuntimeError>> {
        Box::pin(async move {
            self.publish(envelope, publication.into_downstream_first_byte())
                .await
        })
    }

    fn publish_unprocessed<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> crate::BoxFuture<'a, Result<(), RuntimeError>> {
        Box::pin(async move {
            let publication = DownstreamFirstByte::new(Arc::new(|| {}));
            self.publish(bytes, publication).await
        })
    }

    fn publish_trailers<'a>(
        &'a mut self,
        trailers: &'a [HeaderField],
    ) -> crate::BoxFuture<'a, Result<(), RuntimeError>> {
        Box::pin(async move {
            let mut retained = Vec::new();
            retained
                .try_reserve_exact(trailers.len())
                .map_err(|_| RuntimeError::LimitExceeded)?;
            retained.extend_from_slice(trailers);
            self.trailers = Some(retained);
            Ok(())
        })
    }

    fn finish(&mut self) -> crate::BoxFuture<'_, Result<(), RuntimeError>> {
        let trailers = self.trailers.take();
        Box::pin(async move { self.finish_with(trailers).await })
    }

    fn terminate(
        &mut self,
        reason: crate::StreamResponseRelayErrorKind,
    ) -> crate::BoxFuture<'_, Result<(), RuntimeError>> {
        let error = stream_relay_failure(reason);
        Box::pin(async move {
            self.commands
                .send(ActiveResponseCommand::Fail(error))
                .await
                .map_err(|_| RuntimeError::RequestRejected)
        })
    }
}

impl crate::SseResponseSink for ActiveResponseSink {
    fn publish_event<'a>(
        &'a mut self,
        bytes: &'a [u8],
        publication: &'a crate::SseResponseEventPublication,
    ) -> crate::BoxFuture<'a, Result<(), RuntimeError>> {
        let first_byte = publication.downstream_first_byte();
        Box::pin(async move { self.publish(bytes, first_byte).await })
    }

    fn publish_unprocessed<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> crate::BoxFuture<'a, Result<(), RuntimeError>> {
        Box::pin(async move {
            let publication = DownstreamFirstByte::new(Arc::new(|| {}));
            self.publish(bytes, publication).await
        })
    }

    fn finish(
        &mut self,
        trailers: Option<Vec<HeaderField>>,
    ) -> crate::BoxFuture<'_, Result<(), RuntimeError>> {
        Box::pin(async move { self.finish_with(trailers).await })
    }

    fn terminate(&mut self, reason: crate::SseResponseRelayErrorKind) {
        self.try_fail(sse_relay_failure(reason));
    }
}

const fn stream_relay_failure(reason: crate::StreamResponseRelayErrorKind) -> RuntimeError {
    match reason {
        crate::StreamResponseRelayErrorKind::Denied
        | crate::StreamResponseRelayErrorKind::Cancelled => RuntimeError::RequestRejected,
        crate::StreamResponseRelayErrorKind::AtCapacity => {
            RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::GlobalCapacityExceeded)
        }
        crate::StreamResponseRelayErrorKind::RequestAtCapacity => {
            RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::RequestCapacityExceeded)
        }
        crate::StreamResponseRelayErrorKind::PublicationCapacity(cause) => {
            RuntimeError::BodyStorageCharge(cause)
        }
        crate::StreamResponseRelayErrorKind::QuotaSubjectAtCapacity => {
            RuntimeError::BodyStorageCharge(
                crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            )
        }
        crate::StreamResponseRelayErrorKind::EncodedMessageTooLarge
        | crate::StreamResponseRelayErrorKind::DecodedMessageTooLarge
        | crate::StreamResponseRelayErrorKind::TrailersTooLarge => RuntimeError::LimitExceeded,
        _ => RuntimeError::ServiceFailure,
    }
}

const fn sse_relay_failure(reason: crate::SseResponseRelayErrorKind) -> RuntimeError {
    match reason {
        crate::SseResponseRelayErrorKind::Denied | crate::SseResponseRelayErrorKind::Cancelled => {
            RuntimeError::RequestRejected
        }
        crate::SseResponseRelayErrorKind::AtCapacity => {
            RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::GlobalCapacityExceeded)
        }
        crate::SseResponseRelayErrorKind::RequestAtCapacity => {
            RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::RequestCapacityExceeded)
        }
        crate::SseResponseRelayErrorKind::PublicationCapacity(cause) => {
            RuntimeError::BodyStorageCharge(cause)
        }
        crate::SseResponseRelayErrorKind::QuotaSubjectAtCapacity => {
            RuntimeError::BodyStorageCharge(
                crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            )
        }
        crate::SseResponseRelayErrorKind::LineTooLarge
        | crate::SseResponseRelayErrorKind::EventTooLarge => RuntimeError::LimitExceeded,
        _ => RuntimeError::ServiceFailure,
    }
}

impl ProcessedSource {
    fn new(
        content: Vec<u8>,
        trailers: Vec<Vec<u8>>,
        charge: Option<crate::payload_budget::PayloadCharge>,
        publication: DownstreamFirstByte,
        delivery: tokio::sync::oneshot::Sender<()>,
        body_publication: DownstreamBodyPublication,
    ) -> (Self, ProcessedPublicationGuard) {
        let charge = charge.map(Arc::new);
        let queued = Arc::new(Mutex::new(Some(ProcessedQueue {
            content: Some(Bytes::from_owner(ChargedProcessedContent {
                bytes: content,
                _charge: charge.clone(),
            })),
            trailers: Some(trailers),
            _charge: charge,
        })));
        let cancelled = ForwardingCancellation::new();
        let guard = ProcessedPublicationGuard {
            armed: true,
            queued: queued.clone(),
            cancelled: cancelled.clone(),
        };
        (
            Self {
                queued,
                cancelled,
                publication,
                delivery: Some(delivery),
                body_publication,
            },
            guard,
        )
    }

    fn poll_published(&self, context: &Context<'_>) -> Poll<()> {
        self.publication.poll_written(context)
    }
}

enum H1FixedValidation {
    Complete,
    Handoff(ForwardingResponseFinalDisposition),
}

impl ResponseSource {
    fn poll_data(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<DownstreamBodyChunk>, RuntimeError>> {
        match self {
            Self::Local(response) => response.poll_body_chunk(context).map_ok_chunk(),
            Self::Forwarded(body) => body.poll_data(context).map_ok_chunk(),
            Self::Fixed(body) => Poll::Ready(Ok(body.take().map(DownstreamBodyChunk::Fixed))),
            Self::OriginH2 { data, sent } => {
                if let Some(chunk) = data.take() {
                    Poll::Ready(Ok(Some(chunk)))
                } else {
                    Pin::new(sent).poll(context).map(|result| {
                        result
                            .map(|()| None)
                            .map_err(|_| RuntimeError::ServiceFailure)
                    })
                }
            }
            Self::Processed(source) => {
                if source.cancelled.is_cancelled() {
                    return Poll::Ready(Err(RuntimeError::RequestRejected));
                }
                if source.poll_published(context).is_pending() {
                    Poll::Pending
                } else {
                    let mut queued = source
                        .queued
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(queued) = queued.as_mut() else {
                        return Poll::Ready(Err(RuntimeError::RequestRejected));
                    };
                    Poll::Ready(Ok(queued
                        .content
                        .take()
                        .filter(|content| !content.is_empty())
                        .map(|content| DownstreamBodyChunk::Processed {
                            content,
                            acknowledgement: if queued
                                .trailers
                                .as_ref()
                                .is_some_and(|trailers| !trailers.is_empty())
                            {
                                None
                            } else {
                                source.delivery.take().map(|delivery| {
                                    let state = QueuedSegmentState::new(
                                        source.publication.clone(),
                                        delivery,
                                    );
                                    source
                                        .body_publication
                                        .register_data(QueuedSegmentLease::new(state))
                                })
                            },
                        })))
                }
            }
            Self::Original(source) => {
                if source.cancelled.is_cancelled() {
                    return Poll::Ready(Err(RuntimeError::RequestRejected));
                }
                if source.poll_published(context).is_pending() {
                    return Poll::Pending;
                }
                let result = {
                    let mut slot = source
                        .response
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(response) = slot.as_mut() else {
                        return Poll::Ready(Ok(None));
                    };
                    response.poll_chunk(context)
                };
                match result {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(chunk)) => {
                        Poll::Ready(Ok(chunk.map(|chunk| DownstreamBodyChunk::Original {
                            chunk,
                            offset: 0,
                            acknowledgement: source.register_data(),
                        })))
                    }
                    Poll::Ready(Err(HttpResponseSourceError::Cancelled)) => {
                        source.complete(ForwardingDeliveryOutcome::DownstreamCancelled);
                        Poll::Ready(Err(RuntimeError::RequestRejected))
                    }
                    Poll::Ready(Err(_)) => {
                        source.complete(ForwardingDeliveryOutcome::DeliveryFailed);
                        Poll::Ready(Err(RuntimeError::ServiceFailure))
                    }
                }
            }
            Self::Active(source) => source.poll_data(context),
            #[cfg(test)]
            Self::Scripted(source) => source.poll_data(),
        }
    }

    fn poll_ordered_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<Vec<u8>>>, RuntimeError>> {
        match self {
            Self::Local(response) => match response.poll_trailers(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(trailers)) => {
                    Poll::Ready(trailers.as_ref().map(runtime_trailer_lines).transpose())
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            },
            Self::Forwarded(body) => match body.poll_trailers_for_downstream(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(trailers)) => {
                    Poll::Ready(trailers.as_deref().map(trailer_lines).transpose())
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            },
            Self::Fixed(_) | Self::OriginH2 { .. } => Poll::Ready(Ok(None)),
            Self::Processed(source) => {
                if source.cancelled.is_cancelled() {
                    return Poll::Ready(Err(RuntimeError::RequestRejected));
                }
                if source.poll_published(context).is_pending() {
                    Poll::Pending
                } else {
                    let trailers = source
                        .queued
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_mut()
                        .and_then(|queued| queued.trailers.take());
                    if let Some(delivery) = source.delivery.take() {
                        let state = QueuedSegmentState::new(source.publication.clone(), delivery);
                        source
                            .body_publication
                            .register_terminal(QueuedSegmentLease::new(state));
                    }
                    Poll::Ready(Ok(trailers.filter(|trailers| !trailers.is_empty())))
                }
            }
            Self::Original(source) => {
                if source.cancelled.is_cancelled() {
                    return Poll::Ready(Err(RuntimeError::RequestRejected));
                }
                if source.poll_published(context).is_pending() {
                    return Poll::Pending;
                }
                let result = {
                    let mut slot = source
                        .response
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(response) = slot.as_mut() else {
                        return Poll::Ready(Ok(None));
                    };
                    response.poll_trailers(context)
                };
                match result {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(trailers)) => match trailer_lines(&trailers) {
                        Ok(trailers) => {
                            source.register_terminal();
                            Poll::Ready(Ok((!trailers.is_empty()).then_some(trailers)))
                        }
                        Err(error) => {
                            source.complete(ForwardingDeliveryOutcome::DeliveryFailed);
                            Poll::Ready(Err(error))
                        }
                    },
                    Poll::Ready(Err(HttpResponseSourceError::Cancelled)) => {
                        source.complete(ForwardingDeliveryOutcome::DownstreamCancelled);
                        Poll::Ready(Err(RuntimeError::RequestRejected))
                    }
                    Poll::Ready(Err(_)) => {
                        source.complete(ForwardingDeliveryOutcome::DeliveryFailed);
                        Poll::Ready(Err(RuntimeError::ServiceFailure))
                    }
                }
            }
            Self::Active(source) => source.poll_trailers(context),
            #[cfg(test)]
            Self::Scripted(source) => source.poll_ordered_trailers(),
        }
    }

    fn poll_h1_fixed_validation(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<H1FixedValidation, RuntimeError>> {
        match self {
            Self::Forwarded(body) => match body.poll_end_metadata(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => body
                    .handoff_final_delivery()
                    .map(H1FixedValidation::Handoff)
                    .into(),
            },
            Self::Processed(source) => {
                if source.cancelled.is_cancelled() {
                    return Poll::Ready(Err(RuntimeError::RequestRejected));
                }
                if source.poll_published(context).is_pending() {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(H1FixedValidation::Complete))
                }
            }
            Self::Original(_) | Self::Active(_) => self
                .poll_ordered_trailers(context)
                .map_ok(|_| H1FixedValidation::Complete),
            _ => self
                .poll_ordered_trailers(context)
                .map_ok(|_| H1FixedValidation::Complete),
        }
    }
}

trait PollChunkExt<T> {
    fn map_ok_chunk(self) -> Poll<Result<Option<DownstreamBodyChunk>, RuntimeError>>;
}

impl PollChunkExt<BodyChunk> for Poll<Result<Option<BodyChunk>, RuntimeError>> {
    fn map_ok_chunk(self) -> Poll<Result<Option<DownstreamBodyChunk>, RuntimeError>> {
        self.map(|result| result.map(|chunk| chunk.map(DownstreamBodyChunk::local)))
    }
}

impl PollChunkExt<ForwardingResponseChunk>
    for Poll<Result<Option<ForwardingResponseChunk>, RuntimeError>>
{
    fn map_ok_chunk(self) -> Poll<Result<Option<DownstreamBodyChunk>, RuntimeError>> {
        self.map(|result| result.map(|chunk| chunk.map(DownstreamBodyChunk::forwarded)))
    }
}

fn runtime_trailer_lines(trailers: &RuntimeTrailers) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let mut lines = Vec::new();
    lines
        .try_reserve_exact(trailers.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for field in trailers.iter() {
        lines.push(trailer_line(field.name().as_bytes(), field.value())?);
    }
    Ok(lines)
}

fn trailer_lines<'a>(
    fields: impl IntoIterator<Item = &'a HeaderField>,
) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let fields = fields.into_iter();
    let mut lines = Vec::new();
    lines
        .try_reserve_exact(fields.size_hint().0)
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for field in fields {
        lines.push(trailer_line(
            field.name().as_str().as_bytes(),
            field.value().as_bytes(),
        )?);
    }
    Ok(lines)
}

#[cfg(test)]
fn header_map_trailer_lines(headers: &HeaderMap) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let mut lines = Vec::new();
    lines
        .try_reserve_exact(headers.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for (name, value) in headers {
        lines.push(trailer_line(name.as_str().as_bytes(), value.as_bytes())?);
    }
    Ok(lines)
}

fn trailer_line(name: &[u8], value: &[u8]) -> Result<Vec<u8>, RuntimeError> {
    let capacity = name
        .len()
        .checked_add(value.len())
        .and_then(|length| length.checked_add(4))
        .ok_or(RuntimeError::LimitExceeded)?;
    let mut line = Vec::new();
    line.try_reserve_exact(capacity)
        .map_err(|_| RuntimeError::LimitExceeded)?;
    line.extend_from_slice(name);
    line.extend_from_slice(b": ");
    line.extend_from_slice(value);
    line.extend_from_slice(b"\r\n");
    Ok(line)
}

fn trailer_map(lines: &[Vec<u8>]) -> Result<HeaderMap, RuntimeError> {
    let mut headers = HeaderMap::new();
    headers
        .try_reserve(lines.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for line in lines {
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or(RuntimeError::InvalidInput)?;
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(RuntimeError::InvalidInput)?;
        let name =
            http::HeaderName::from_bytes(&line[..colon]).map_err(|_| RuntimeError::InvalidInput)?;
        let value = line[colon + 1..]
            .strip_prefix(b" ")
            .unwrap_or(&line[colon + 1..]);
        let value = http::HeaderValue::from_bytes(value).map_err(|_| RuntimeError::InvalidInput)?;
        headers
            .try_append(name, value)
            .map_err(|_| RuntimeError::LimitExceeded)?;
    }
    Ok(headers)
}

pub(crate) enum DownstreamBodyChunk {
    Local {
        chunk: BodyChunk,
        offset: usize,
    },
    Forwarded {
        chunk: ForwardingResponseChunk,
        offset: usize,
        final_disposition: Option<ForwardingResponseFinalDisposition>,
    },
    Fixed(Bytes),
    Processed {
        content: Bytes,
        acknowledgement: Option<DownstreamSegmentAck>,
    },
    Original {
        chunk: HttpResponseSourceChunk,
        offset: usize,
        acknowledgement: DownstreamSegmentAck,
    },
    #[cfg(test)]
    Scripted(Bytes),
}

impl Drop for DownstreamBodyChunk {
    fn drop(&mut self) {
        if let Self::Forwarded {
            final_disposition, ..
        } = self
        {
            final_disposition.take();
        }
    }
}

impl DownstreamBodyChunk {
    fn local(chunk: BodyChunk) -> Self {
        Self::Local { chunk, offset: 0 }
    }

    fn forwarded(chunk: ForwardingResponseChunk) -> Self {
        Self::Forwarded {
            chunk,
            offset: 0,
            final_disposition: None,
        }
    }

    fn retain_final_disposition(&mut self, disposition: ForwardingResponseFinalDisposition) {
        if let Self::Forwarded {
            final_disposition, ..
        } = self
        {
            *final_disposition = Some(disposition);
        }
    }
}

impl Buf for DownstreamBodyChunk {
    fn remaining(&self) -> usize {
        match self {
            Self::Local { chunk, offset } => chunk.as_bytes().len().saturating_sub(*offset),
            Self::Forwarded { chunk, offset, .. } => chunk.len().saturating_sub(*offset),
            Self::Fixed(bytes) => bytes.remaining(),
            Self::Processed {
                content,
                acknowledgement,
            } => {
                if acknowledgement
                    .as_ref()
                    .is_none_or(DownstreamSegmentAck::can_transport_write)
                {
                    content.remaining()
                } else {
                    0
                }
            }
            Self::Original {
                chunk,
                offset,
                acknowledgement,
            } => {
                if acknowledgement.can_transport_write() {
                    chunk.as_bytes().len().saturating_sub(*offset)
                } else {
                    0
                }
            }
            #[cfg(test)]
            Self::Scripted(bytes) => bytes.remaining(),
        }
    }

    fn chunk(&self) -> &[u8] {
        match self {
            Self::Local { chunk, offset } => &chunk.as_bytes()[*offset..],
            Self::Forwarded { chunk, offset, .. } => &chunk.as_bytes()[*offset..],
            Self::Fixed(bytes) => bytes.chunk(),
            Self::Processed {
                content,
                acknowledgement,
            } if acknowledgement
                .as_ref()
                .is_none_or(DownstreamSegmentAck::can_transport_write) =>
            {
                content.chunk()
            }
            Self::Processed { .. } => &[],
            Self::Original {
                chunk,
                offset,
                acknowledgement,
            } if acknowledgement.can_transport_write() => &chunk.as_bytes()[*offset..],
            Self::Original { .. } => &[],
            #[cfg(test)]
            Self::Scripted(bytes) => bytes.chunk(),
        }
    }

    fn advance(&mut self, count: usize) {
        assert!(
            count <= self.remaining(),
            "body chunk advance exceeds remaining bytes"
        );
        match self {
            Self::Local { offset, .. } => *offset += count,
            Self::Forwarded {
                chunk,
                offset,
                final_disposition,
            } => {
                *offset += count;
                if *offset == chunk.len()
                    && let Some(disposition) = final_disposition.as_mut()
                {
                    disposition.delivered();
                }
            }
            Self::Fixed(bytes) => bytes.advance(count),
            Self::Processed {
                content,
                acknowledgement,
            } => {
                content.advance(count);
                if let Some(acknowledgement) = acknowledgement.as_mut() {
                    acknowledgement.advance(count, content.remaining());
                }
            }
            Self::Original {
                chunk,
                offset,
                acknowledgement,
            } => {
                *offset += count;
                acknowledgement.advance(count, chunk.as_bytes().len().saturating_sub(*offset));
            }
            #[cfg(test)]
            Self::Scripted(bytes) => bytes.advance(count),
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct DownstreamResponseBody {
    header_policy: crate::HttpIngressHeaderPolicy,
    source: Option<ResponseSource>,
    supports_trailers: bool,
    http1: bool,
    h1_remaining: Option<u64>,
    pending_h1_final: Option<DownstreamBodyChunk>,
    source_done: bool,
    data_done: bool,
    trailers_done: bool,
    terminal_error: Option<RuntimeError>,
    cancellation: Option<H2StreamCancellation>,
    h1_cancellation: Option<H1ResponseCancellation>,
    opaque_owner: Option<OpaqueResponseOwner>,
    body_owner: Option<OpaqueResponseOwner>,
    forwarding_terminal: Option<DownstreamForwardingTerminal>,
}

impl DownstreamResponseBody {
    pub(crate) fn set_header_policy(&mut self, policy: crate::HttpIngressHeaderPolicy) {
        self.header_policy = policy;
    }

    fn empty() -> Self {
        Self::empty_with_owner(None)
    }

    fn empty_with_owner(opaque_owner: Option<OpaqueResponseOwner>) -> Self {
        Self {
            header_policy: crate::HttpIngressHeaderPolicy::default(),
            source: None,
            supports_trailers: false,
            http1: true,
            h1_remaining: None,
            pending_h1_final: None,
            source_done: true,
            data_done: true,
            trailers_done: true,
            terminal_error: None,
            cancellation: None,
            h1_cancellation: None,
            opaque_owner,
            body_owner: None,
            forwarding_terminal: None,
        }
    }

    fn streaming(
        source: ResponseSource,
        supports_trailers: bool,
        http1: bool,
        h1_remaining: Option<u64>,
        cancellation: Option<H2StreamCancellation>,
        opaque_owner: Option<OpaqueResponseOwner>,
    ) -> Self {
        Self {
            header_policy: crate::HttpIngressHeaderPolicy::default(),
            source: Some(source),
            supports_trailers,
            http1,
            h1_remaining,
            pending_h1_final: None,
            source_done: false,
            data_done: false,
            trailers_done: false,
            terminal_error: None,
            cancellation,
            h1_cancellation: None,
            opaque_owner,
            body_owner: None,
            forwarding_terminal: None,
        }
    }

    pub(crate) fn retain_owner(&mut self, owner: OpaqueResponseOwner) {
        self.opaque_owner = Some(match self.opaque_owner.take() {
            Some(existing) => Box::new((existing, owner)),
            None => owner,
        });
    }

    pub(crate) fn retain_body_owner(&mut self, owner: OpaqueResponseOwner) {
        self.body_owner = Some(match self.body_owner.take() {
            Some(existing) => Box::new((existing, owner)),
            None => owner,
        });
    }

    pub(crate) fn retain_forwarding_terminal(&mut self, terminal: DownstreamForwardingTerminal) {
        assert!(
            self.forwarding_terminal.is_none(),
            "a downstream body retains at most one forwarding terminal"
        );
        // Even an empty response must pass through one downstream body poll.
        // Holding this marker makes `is_end_stream` false until that poll, so
        // conversion alone cannot complete the forwarding terminal.
        self.forwarding_terminal = Some(terminal);
    }

    pub(crate) fn set_h1_cancellation(&mut self, cancellation: H1ResponseCancellation) {
        assert!(self.http1, "H1 response cancellation requires an H1 body");
        self.h1_cancellation = Some(cancellation);
    }

    fn source_mut(&mut self) -> &mut ResponseSource {
        self.source
            .as_mut()
            .expect("a streaming response retains its source until terminal completion")
    }

    fn fail(&mut self, error: RuntimeError) {
        if let Some(cancellation) = self.cancellation.as_ref() {
            cancellation.cancel();
        }
        self.opaque_owner.take();
        if let Some(terminal) = self.forwarding_terminal.take() {
            terminal.failed();
        }
        if let Some(source) = self.source.as_mut() {
            source.complete_ordinary_forwarding_delivery(false);
        }
        self.terminal_error = Some(error);
    }

    fn finish(&mut self) {
        if let Some(terminal) = self.forwarding_terminal.as_ref() {
            terminal.source_complete();
        }
        self.opaque_owner.take();
        if let Some(source) = self.source.as_mut() {
            source.complete_ordinary_forwarding_delivery(true);
        }
        self.source.take();
    }

    fn poll_source_ordered_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<Vec<u8>>>, RuntimeError>> {
        if self.trailers_done {
            return Poll::Ready(Ok(None));
        }
        match self.source_mut().poll_ordered_trailers(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(trailers)) => {
                self.trailers_done = true;
                let trailers = trailers
                    .map(|mut lines| {
                        lines.retain(|line| {
                            let name = line.split(|byte| *byte == b':').next().unwrap_or_default();
                            std::str::from_utf8(name).is_ok_and(|name| {
                                !self.header_policy.protects(&name.to_ascii_lowercase())
                            })
                        });
                        lines
                    })
                    .filter(|lines| !lines.is_empty());
                Poll::Ready(Ok(trailers))
            }
            Poll::Ready(Err(error)) => {
                self.fail(error);
                Poll::Ready(Err(error))
            }
        }
    }

    fn poll_h1_eof(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<DownstreamBodyChunk, RuntimeError>>> {
        match self.poll_source_ordered_trailers(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_)) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
        }
    }

    fn poll_h1_fixed_final(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<DownstreamBodyChunk, RuntimeError>>> {
        if !self.source_done {
            match self.source_mut().poll_data(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(None)) => self.source_done = true,
                Poll::Ready(Ok(Some(_))) => {
                    self.fail(RuntimeError::InvalidInput);
                    return Poll::Ready(Some(Err(RuntimeError::InvalidInput)));
                }
                Poll::Ready(Err(error)) => {
                    self.fail(error);
                    return Poll::Ready(Some(Err(error)));
                }
            }
        }
        match self.source_mut().poll_h1_fixed_validation(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(validation)) => {
                match validation {
                    H1FixedValidation::Complete => self.trailers_done = true,
                    H1FixedValidation::Handoff(disposition) => {
                        self.pending_h1_final
                            .as_mut()
                            .expect("an exact-length response retains its final chunk")
                            .retain_final_disposition(disposition);
                        self.trailers_done = true;
                    }
                }
                // Hyper may finish a Content-Length response immediately
                // after this final DATA frame, without another body poll.
                if let Some(terminal) = self.forwarding_terminal.as_ref() {
                    terminal.source_complete();
                }
                Poll::Ready(Some(Ok(self.pending_h1_final.take().expect(
                    "an exact-length response retains its final chunk until validation",
                ))))
            }
            Poll::Ready(Err(error)) => {
                self.fail(error);
                Poll::Ready(Some(Err(error)))
            }
        }
    }
}

impl DownstreamResponseBody {
    fn poll_data_chunk(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<DownstreamBodyChunk, RuntimeError>>> {
        let body = self.get_mut();
        if let Some(error) = body.terminal_error {
            return Poll::Ready(Some(Err(error)));
        }
        if body.pending_h1_final.is_some() {
            return body.poll_h1_fixed_final(context);
        }
        if body.data_done {
            return if body.supports_trailers {
                Poll::Ready(None)
            } else {
                body.poll_h1_eof(context)
            };
        }
        match body.source_mut().poll_data(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(chunk))) => {
                let chunk_bytes = u64::try_from(chunk.remaining()).unwrap_or(u64::MAX);
                if let Some(remaining) = body.h1_remaining.as_mut() {
                    let Some(next) = remaining.checked_sub(chunk_bytes) else {
                        body.fail(RuntimeError::InvalidInput);
                        return Poll::Ready(Some(Err(RuntimeError::InvalidInput)));
                    };
                    *remaining = next;
                    if next == 0 {
                        body.pending_h1_final = Some(chunk);
                        body.data_done = true;
                        return body.poll_h1_fixed_final(context);
                    }
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Ok(None)) => {
                if body.h1_remaining.is_some_and(|remaining| remaining != 0) {
                    body.fail(RuntimeError::InvalidInput);
                    return Poll::Ready(Some(Err(RuntimeError::InvalidInput)));
                }
                body.data_done = true;
                if body.supports_trailers {
                    Poll::Ready(None)
                } else {
                    body.poll_h1_eof(context)
                }
            }
            Poll::Ready(Err(error)) => {
                body.fail(error);
                Poll::Ready(Some(Err(error)))
            }
        }
    }

    fn poll_trailer_map(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, RuntimeError>> {
        let body = self.get_mut();
        if let Some(error) = body.terminal_error {
            return Poll::Ready(Err(error));
        }
        if !body.data_done {
            body.fail(RuntimeError::InvalidInput);
            return Poll::Ready(Err(RuntimeError::InvalidInput));
        }
        match body.poll_source_ordered_trailers(context) {
            Poll::Ready(Ok(trailers)) => {
                body.finish();
                Poll::Ready(trailers.as_deref().map(trailer_map).transpose())
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl Body for DownstreamResponseBody {
    type Data = DownstreamBodyChunk;
    type Error = RuntimeError;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut body = self;
        if body
            .h1_cancellation
            .as_ref()
            .is_some_and(|cancellation| cancellation.poll_cancelled(context).is_ready())
        {
            body.as_mut().get_mut().fail(RuntimeError::RequestRejected);
            return Poll::Ready(Some(Err(RuntimeError::RequestRejected)));
        }
        match body.as_mut().poll_data_chunk(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(result)) => Poll::Ready(Some(result.map(Frame::data))),
            Poll::Ready(None) if body.http1 || !body.supports_trailers => Poll::Ready(None),
            Poll::Ready(None) => match body.poll_trailer_map(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(Some(trailers))) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
                Poll::Ready(Ok(None)) => Poll::Ready(None),
                Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.trailers_done
            && self.pending_h1_final.is_none()
            && self
                .forwarding_terminal
                .as_ref()
                .is_none_or(DownstreamForwardingTerminal::source_is_complete)
    }

    fn size_hint(&self) -> SizeHint {
        if self.source.is_none() {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}

impl Http1OrderedBody for DownstreamResponseBody {
    fn poll_http1_ordered_trailers(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Http1OrderedTrailers>, Self::Error>> {
        let body = self.get_mut();
        if body
            .h1_cancellation
            .as_ref()
            .is_some_and(|cancellation| cancellation.poll_cancelled(context).is_ready())
        {
            body.fail(RuntimeError::RequestRejected);
            return Poll::Ready(Err(RuntimeError::RequestRejected));
        }
        if let Some(error) = body.terminal_error {
            return Poll::Ready(Err(error));
        }
        if !body.data_done {
            body.fail(RuntimeError::InvalidInput);
            return Poll::Ready(Err(RuntimeError::InvalidInput));
        }
        match body.poll_source_ordered_trailers(context) {
            Poll::Ready(Ok(trailers)) => {
                body.finish();
                Poll::Ready(
                    trailers
                        .map(|lines| {
                            Http1OrderedTrailers::from_lines(lines)
                                .map_err(|_| RuntimeError::InvalidInput)
                        })
                        .transpose(),
                )
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl Drop for DownstreamResponseBody {
    fn drop(&mut self) {
        if !self.is_end_stream() {
            if let Some(cancellation) = self.cancellation.as_ref() {
                cancellation.cancel();
            }
            if let Some(terminal) = self.forwarding_terminal.take() {
                terminal.cancelled();
            }
        }
    }
}

#[cfg(test)]
struct ScriptedSource {
    data: std::collections::VecDeque<Result<Option<Bytes>, RuntimeError>>,
    trailers: Option<Result<Option<HeaderMap>, RuntimeError>>,
}

#[cfg(test)]
impl ScriptedSource {
    fn poll_data(&mut self) -> Poll<Result<Option<DownstreamBodyChunk>, RuntimeError>> {
        Poll::Ready(
            self.data
                .pop_front()
                .unwrap_or(Ok(None))
                .map(|chunk| chunk.map(DownstreamBodyChunk::Scripted)),
        )
    }

    fn poll_ordered_trailers(&mut self) -> Poll<Result<Option<Vec<Vec<u8>>>, RuntimeError>> {
        Poll::Ready(
            self.trailers
                .take()
                .unwrap_or(Ok(None))
                .and_then(|trailers| trailers.as_ref().map(header_map_trailer_lines).transpose()),
        )
    }
}

#[path = "downstream_response"]
#[cfg(test)]
mod tests {
    #[path = "completion_tests.rs"]
    mod completion_tests;
    #[path = "passive_pump_tests.rs"]
    mod passive_pump_tests;

    use std::convert::Infallible;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use http::Request;
    use http::header::HeaderValue;
    use http_access_types::{
        BodyLimits, BodyRepresentation, HeaderName, HeaderValue as NeutralHeaderValue,
        RedirectPolicy, ResponsePolicy,
    };
    use http_body_util::{BodyExt as _, Empty};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::*;
    use crate::forwarding_response::ForwardingResponseDriver;
    use crate::test_body::TestBody;
    use crate::{
        BodyBounds, BoxFuture, Clock, ForwardingAdmission, ForwardingCancellation,
        ForwardingDeliveryCompletion, ForwardingDownstreamAbort, ForwardingLocalResponse,
        ForwardingObservation, ForwardingRequestHead, ForwardingResponseHead, ForwardingRetention,
        ForwardingSourceCompletion, ForwardingTerminal, ForwardingTerminalOutcome,
        ForwardingTerminalOwner, LocalResponsePolicy, ObservationDelivery, ObservationRecord,
        RuntimeBody,
    };

    struct TestClock(AtomicU64);

    struct NonWritableHttp1 {
        request: &'static [u8],
        offset: usize,
    }

    impl NonWritableHttp1 {
        fn new() -> Self {
            Self {
                request: b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n",
                offset: 0,
            }
        }
    }

    impl AsyncRead for NonWritableHttp1 {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let remaining = &self.request[self.offset..];
            let count = remaining.len().min(buffer.remaining());
            buffer.put_slice(&remaining[..count]);
            self.offset += count;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for NonWritableHttp1 {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Clock for TestClock {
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

    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingDownstreamAbort(Arc<AtomicUsize>);

    impl ForwardingDownstreamAbort for RecordingDownstreamAbort {
        fn abort(self: Box<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingTerminal {
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    }

    struct CancellingCompletedTerminal {
        cancellation: Option<ForwardingCancellation>,
    }

    impl ForwardingTerminal for CancellingCompletedTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            assert_eq!(outcome, ForwardingTerminalOutcome::Completed);
            if let Some(cancellation) = self.cancellation.take() {
                cancellation.cancel();
            }
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {
            if let Some(cancellation) = self.cancellation.take() {
                cancellation.cancel();
            }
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

    fn forwarding_response_policy(wire_bytes: u64) -> ResponsePolicy {
        ResponsePolicy::new(
            BodyLimits::new(wire_bytes, wire_bytes, 1, 1, wire_bytes, 4, 128).unwrap(),
            1_000,
            RedirectPolicy::ReturnToCaller,
        )
        .unwrap()
    }

    type TrackedDownstreamBody = (
        DownstreamResponseBody,
        Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    );

    fn tracked_exact_h1_body() -> TrackedDownstreamBody {
        tracked_exact_h1_body_with(Bytes::from_static(b"complete"))
    }

    fn tracked_exact_h1_body_with(bytes: Bytes) -> TrackedDownstreamBody {
        tracked_exact_h1_body_with_observation(bytes, None)
    }

    fn tracked_exact_h1_body_with_observation(
        bytes: Bytes,
        observation: Option<crate::forwarding_resources::SharedForwardingObservation>,
    ) -> TrackedDownstreamBody {
        let content_length = u64::try_from(bytes.len()).unwrap();
        let source = TestBody::from(bytes);
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let preparation = ForwardingResponseBody::prepare(
            &source,
            forwarding_response_policy(content_length.max(1)),
            clock,
            10_000,
        )
        .unwrap();
        let aborts = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let forwarded = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            observation,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            None,
            Some(Box::new(RecordingDownstreamAbort(Arc::clone(&aborts)))),
        );
        (
            DownstreamResponseBody::streaming(
                ResponseSource::Forwarded(Box::new(forwarded)),
                false,
                true,
                Some(content_length),
                None,
                None,
            ),
            outcomes,
            aborts,
            abandons,
        )
    }

    fn body_with_terminal_source_cancellation(
        bytes: Bytes,
    ) -> (ForwardingResponseBody, ForwardingCancellation) {
        let wire_bytes = u64::try_from(bytes.len()).unwrap();
        let source = TestBody::from(bytes);
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let preparation = ForwardingResponseBody::prepare(
            &source,
            forwarding_response_policy(wire_bytes.max(1)),
            clock,
            10_000,
        )
        .unwrap();
        let source_cancellation = ForwardingCancellation::new();
        let body = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            source_cancellation.clone(),
            ForwardingTerminalOwner::new(CancellingCompletedTerminal {
                cancellation: Some(source_cancellation.clone()),
            }),
            None,
            Some(Box::new(RecordingDownstreamAbort(Arc::new(
                AtomicUsize::new(0),
            )))),
        );
        (body, source_cancellation)
    }

    async fn wait_for_terminal_outcome(
        outcomes: &Mutex<Vec<ForwardingTerminalOutcome>>,
        expected: ForwardingTerminalOutcome,
    ) {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if outcomes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_slice()
                    == [expected]
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the final response disposition must settle terminal ownership");
    }

    struct DeliveryObservation(Arc<Mutex<Vec<String>>>);

    impl ForwardingObservation for DeliveryObservation {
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
            self.0
                .lock()
                .unwrap()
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
            self.0.lock().unwrap().push(format!(
                "delivery:{:?}:{:?}",
                completion.outcome(),
                completion.provenance()
            ));
        }
    }

    #[test]
    fn cancelled_original_does_not_wait_for_its_unwritten_head() {
        for trailers in [false, true] {
            for cancelled in [false, true] {
                let cancellation = ForwardingCancellation::new();
                let publication = DownstreamFirstByte::new(Arc::new(|| {}));
                let mut source = ResponseSource::Original(Box::new(OriginalSource {
                    response: Arc::new(Mutex::new(None)),
                    cancelled: cancellation.clone(),
                    terminal_registered: false,
                    publication: publication.clone(),
                    delivery: None,
                    body_publication: DownstreamBodyPublication::new(true),
                    transport: OriginalTransportState::default(),
                }));
                if cancelled {
                    cancellation.cancel();
                }
                let mut context = Context::from_waker(std::task::Waker::noop());
                let poll = |source: &mut ResponseSource, context: &mut Context<'_>| {
                    if trailers {
                        source.poll_ordered_trailers(context).map_ok(|_| ())
                    } else {
                        source.poll_data(context).map_ok(|_| ())
                    }
                };
                let result = poll(&mut source, &mut context);
                if cancelled {
                    assert!(
                        matches!(result, Poll::Ready(Err(RuntimeError::RequestRejected))),
                        "trailers={trailers}: cancellation must not wait for an unwritten head"
                    );
                } else {
                    assert!(result.is_pending());
                    publication.written();
                    assert!(matches!(
                        poll(&mut source, &mut context),
                        Poll::Ready(Ok(()))
                    ));
                }
            }
        }
    }

    #[tokio::test]
    async fn synthetic_terminal_finishes_only_after_downstream_eof() {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let terminal = DownstreamForwardingTerminal::new(
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            Arc::new(TestClock(AtomicU64::new(0))),
            None,
        );
        let transport_completion = Arc::clone(&terminal.state);
        let mut response = fixed_response(
            StatusCode::FORBIDDEN,
            HttpVersion::Http2,
            "text/plain",
            b"denied",
        );
        response.body_mut().retain_forwarding_terminal(terminal);
        assert!(outcomes.lock().unwrap().is_empty());

        let frame = poll_fn(|context| Pin::new(response.body_mut()).poll_frame(context))
            .await
            .unwrap()
            .unwrap();
        let Ok(data) = frame.into_data() else {
            panic!("synthetic response must yield DATA");
        };
        assert_eq!(data.chunk(), b"denied");
        assert!(outcomes.lock().unwrap().is_empty());
        assert!(
            poll_fn(|context| Pin::new(response.body_mut()).poll_frame(context))
                .await
                .is_none()
        );
        assert!(outcomes.lock().unwrap().is_empty());
        transport_completion.finish(ForwardingTerminalOutcome::Completed);
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn abandoned_synthetic_body_cancels_terminal() {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let terminal = DownstreamForwardingTerminal::new(
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            Arc::new(TestClock(AtomicU64::new(0))),
            None,
        );
        let mut response = empty_response(StatusCode::FORBIDDEN, HttpVersion::Http2);
        response.body_mut().retain_forwarding_terminal(terminal);
        drop(response);

        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Cancelled).await;
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn hyper_h1_empty_request_synthesis_completes_terminal_from_response_head() {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let terminal = DownstreamForwardingTerminal::new(
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            Arc::new(TestClock(AtomicU64::new(0))),
            None,
        );
        let mut response = empty_response(StatusCode::FORBIDDEN, HttpVersion::Http11);
        retain_forwarding_terminal(&mut response, terminal);
        assert!(response.body().is_end_stream());
        assert!(
            response
                .extensions()
                .get::<hyper::body::AccessRuntimeBodyPublication>()
                .is_some()
        );

        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(1);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: runtime.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        serving.await.unwrap().unwrap();
        assert!(wire.starts_with(b"HTTP/1.1 403 "));
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn synthetic_terminal_reports_exact_local_delivery_outcome() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation = crate::forwarding_resources::SharedForwardingObservation::new(Box::new(
            DeliveryObservation(Arc::clone(&events)),
        ));
        observation.observe_local_response_once(&ForwardingLocalResponse::selected(403));
        let terminal = DownstreamForwardingTerminal::new(
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::new(Mutex::new(Vec::new())),
                abandons: Arc::new(AtomicUsize::new(0)),
            }),
            Arc::new(TestClock(AtomicU64::new(0))),
            Some(observation),
        );
        terminal.state.finish(ForwardingTerminalOutcome::Cancelled);

        tokio::time::timeout(Duration::from_secs(1), async {
            while events.lock().unwrap().len() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            ["local:403", "delivery:DownstreamCancelled:Local"]
        );
    }

    fn method(value: &str) -> HttpMethod {
        HttpMethod::new(value).unwrap()
    }

    fn field(name: &str, value: &[u8]) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name).unwrap(),
            NeutralHeaderValue::new(value.to_vec()).unwrap(),
        )
    }

    struct RetainResponseHook(Arc<AtomicUsize>);

    #[derive(Clone, Copy)]
    enum HeadOnlyResponseDecision {
        Replace,
        Synthesize,
    }

    struct HeadOnlyResponseHook {
        calls: Arc<AtomicUsize>,
        decision: HeadOnlyResponseDecision,
    }

    struct SynthesizeResponseHook;

    struct PendingResponseHook {
        calls: Arc<AtomicUsize>,
        cancellation: Arc<Mutex<Option<ForwardingCancellation>>>,
    }

    struct RetainAfterSourceTerminalCancellation {
        calls: Arc<AtomicUsize>,
        source_cancellation: ForwardingCancellation,
    }

    struct FiniteDeliveryObservation(Arc<Mutex<Vec<ForwardingDeliveryOutcome>>>);

    impl crate::HttpResponseObservation for FiniteDeliveryObservation {
        fn try_source_head(
            &mut self,
            _source_attempt: crate::SourceAttemptId,
            _head: &crate::HttpResponseHead,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn try_source_content(
            &mut self,
            _source_attempt: crate::SourceAttemptId,
            _bytes: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn try_source_trailers(
            &mut self,
            _source_attempt: crate::SourceAttemptId,
            _trailers: &[HeaderField],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn source_complete(&mut self, _completion: crate::HttpResponseSourceCompletion) {}

        fn try_effective(
            &mut self,
            _unit: crate::HttpResponseEffectiveUnit<'_>,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn view_complete(&mut self, _completion: crate::HttpResponseViewCompletion) {}

        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(completion.outcome());
        }
    }

    /// Records finite view and delivery completions with their provenance.
    struct FiniteProvenanceObservation(Arc<Mutex<Vec<String>>>);

    impl crate::HttpResponseObservation for FiniteProvenanceObservation {
        fn try_source_head(
            &mut self,
            _source_attempt: crate::SourceAttemptId,
            _head: &crate::HttpResponseHead,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn try_source_content(
            &mut self,
            _source_attempt: crate::SourceAttemptId,
            _bytes: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn try_source_trailers(
            &mut self,
            _source_attempt: crate::SourceAttemptId,
            _trailers: &[HeaderField],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn source_complete(&mut self, _completion: crate::HttpResponseSourceCompletion) {}

        fn try_effective(
            &mut self,
            _unit: crate::HttpResponseEffectiveUnit<'_>,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn view_complete(&mut self, completion: crate::HttpResponseViewCompletion) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "view:{:?}:{:?}",
                    completion.outcome(),
                    completion.provenance()
                ));
        }

        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "delivery:{:?}:{:?}",
                    completion.outcome(),
                    completion.provenance()
                ));
        }
    }

    impl crate::HttpResponseHook for RetainResponseHook {
        fn process<'a>(
            &'a self,
            _control: crate::HttpResponseControl<'a>,
            _unit: crate::HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, crate::HttpResponseDecision> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(crate::HttpResponseDecision::Continue(
                crate::HttpResponseContent::Retain,
            )))
        }
    }

    impl crate::HttpResponseHook for HeadOnlyResponseHook {
        fn process<'a>(
            &'a self,
            _control: crate::HttpResponseControl<'a>,
            unit: crate::HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, crate::HttpResponseDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(match self.decision {
                HeadOnlyResponseDecision::Replace => crate::HttpResponseDecision::Continue(
                    crate::HttpResponseContent::Replace(crate::HttpResponseReplacement::new(
                        unit.revision(),
                        crate::processing_payload::test_payload(Vec::new()),
                    )),
                ),
                HeadOnlyResponseDecision::Synthesize => {
                    crate::HttpResponseDecision::Synthesize(crate::HttpResponseSynthesis::new(
                        403,
                        vec![field("content-type", b"text/plain")],
                        crate::processing_payload::test_payload(Vec::new()),
                        Vec::new(),
                        crate::HttpUnitConnectionDisposition::KeepAlive,
                    ))
                }
            }))
        }
    }

    impl crate::HttpResponseHook for PendingResponseHook {
        fn process<'a>(
            &'a self,
            control: crate::HttpResponseControl<'a>,
            _unit: crate::HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, crate::HttpResponseDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self
                .cancellation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(control.cancellation_handle());
            Box::pin(std::future::pending())
        }
    }

    impl crate::HttpResponseHook for SynthesizeResponseHook {
        fn process<'a>(
            &'a self,
            _control: crate::HttpResponseControl<'a>,
            _unit: crate::HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, crate::HttpResponseDecision> {
            Box::pin(std::future::ready(crate::HttpResponseDecision::Synthesize(
                crate::HttpResponseSynthesis::new(
                    403,
                    Vec::new(),
                    crate::processing_payload::test_payload(b"blocked".to_vec()),
                    Vec::new(),
                    crate::HttpUnitConnectionDisposition::KeepAlive,
                ),
            )))
        }
    }

    impl crate::HttpResponseHook for RetainAfterSourceTerminalCancellation {
        fn process<'a>(
            &'a self,
            _control: crate::HttpResponseControl<'a>,
            _unit: crate::HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, crate::HttpResponseDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let cancellation = self.source_cancellation.clone();
            Box::pin(async move {
                cancellation.cancelled().await;
                crate::HttpResponseDecision::Continue(crate::HttpResponseContent::Retain)
            })
        }
    }

    struct StreamDecisionHook {
        calls: Arc<AtomicUsize>,
        deny: bool,
    }

    struct RetainSseHook(Arc<AtomicUsize>);

    impl crate::SseResponseHook for RetainSseHook {
        fn process<'a>(
            &'a self,
            _control: crate::SseResponseEventControl<'a>,
            _event: crate::SseResponseEvent<'a>,
        ) -> BoxFuture<'a, crate::SseResponseDecision> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                crate::SseResponseDecision::Continue(crate::SseResponseContinuation::new(
                    crate::SseResponseContent::Retain,
                    None,
                ))
            })
        }
    }

    impl crate::StreamResponseHook for StreamDecisionHook {
        fn process<'a>(
            &'a self,
            _control: crate::StreamResponseMessageControl<'a>,
            _message: crate::StreamResponseMessage<'a>,
        ) -> BoxFuture<'a, crate::StreamResponseDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let deny = self.deny;
            Box::pin(async move {
                if deny {
                    crate::StreamResponseDecision::Deny
                } else {
                    crate::StreamResponseDecision::Continue(crate::StreamResponseContinuation::new(
                        crate::StreamResponseContent::Retain,
                        None,
                    ))
                }
            })
        }
    }

    fn stream_processing(
        calls: Arc<AtomicUsize>,
        deny: bool,
    ) -> crate::ForwardingResponseProcessing {
        let limits = crate::StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
        let binding = crate::StreamResponseBinding::new(
            crate::StreamResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(2048),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::StreamResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap();
        let processing = crate::StreamResponseProcessing::new(
            crate::StreamFramingProfile::Grpc,
            limits,
            binding,
            Arc::new(StreamDecisionHook { calls, deny }),
            crate::StreamResponseAdmission::new(1, 64 * 1024).unwrap(),
            None,
        );
        crate::ForwardingResponseProcessing::new(Some(processing), None, None, None, None).unwrap()
    }

    fn sse_processing(calls: Arc<AtomicUsize>) -> crate::ForwardingResponseProcessing {
        let limits = crate::SseResponseLimits::new(1024, 1024, 4096).unwrap();
        let binding = crate::SseResponseBinding::new(
            crate::SseResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(2048),
                decision_budget: Duration::from_secs(1),
                on_failure: crate::SseResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap();
        let processing = crate::SseResponseProcessing::new(
            limits,
            binding,
            Arc::new(RetainSseHook(calls)),
            crate::SseResponseAdmission::new(1, 64 * 1024).unwrap(),
            None,
        );
        crate::ForwardingResponseProcessing::new(None, Some(processing), None, None, None).unwrap()
    }

    fn response_processing(hook_calls: Arc<AtomicUsize>) -> crate::ForwardingResponseProcessing {
        response_processing_with(
            hook_calls,
            1024,
            crate::HttpResponseFailureAction::Error,
            crate::HttpResponseFailureAction::Error,
        )
    }

    fn response_processing_with(
        hook_calls: Arc<AtomicUsize>,
        encoded_bytes: usize,
        on_failure: crate::HttpResponseFailureAction,
        on_oversize: crate::HttpResponseFailureAction,
    ) -> crate::ForwardingResponseProcessing {
        response_processing_with_observation(
            hook_calls,
            encoded_bytes,
            on_failure,
            on_oversize,
            None,
        )
    }

    fn response_processing_with_observation(
        hook_calls: Arc<AtomicUsize>,
        encoded_bytes: usize,
        on_failure: crate::HttpResponseFailureAction,
        on_oversize: crate::HttpResponseFailureAction,
        observation: Option<Box<dyn crate::HttpResponseObservation>>,
    ) -> crate::ForwardingResponseProcessing {
        response_processing_for_hook(
            Arc::new(RetainResponseHook(hook_calls)),
            encoded_bytes,
            on_failure,
            on_oversize,
            observation,
        )
    }

    fn response_processing_for_hook(
        hook: Arc<dyn crate::HttpResponseHook>,
        encoded_bytes: usize,
        on_failure: crate::HttpResponseFailureAction,
        on_oversize: crate::HttpResponseFailureAction,
        observation: Option<Box<dyn crate::HttpResponseObservation>>,
    ) -> crate::ForwardingResponseProcessing {
        let limits = crate::HttpResponseLimits::new(
            encoded_bytes,
            encoded_bytes,
            encoded_bytes * 2,
            encoded_bytes,
            0,
            0,
            1000,
        )
        .unwrap();
        let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            representation: BodyRepresentation::CanonicalIdentity,
            limits,
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_failure,
            on_unsupported: crate::HttpResponseFailureAction::Error,
            on_oversize,
        })
        .unwrap();
        let admission = crate::HttpResponseAdmission::new(1, 16 * 1024 * 1024).unwrap();
        let processing = HttpResponseProcessing::new(
            crate::HttpResponseGate::new(hook, binding, admission),
            observation,
            None,
        );
        crate::ForwardingResponseProcessing::new(None, None, Some(processing), None, None).unwrap()
    }

    fn response_processing_with_shared_admission(
        hook: Arc<dyn crate::HttpResponseHook>,
        finite_admission: crate::HttpResponseAdmission,
    ) -> crate::ForwardingResponseProcessing {
        let limits = crate::HttpResponseLimits::new(16, 16, 32, 16, 0, 0, 1_000).unwrap();
        let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            representation: BodyRepresentation::CanonicalIdentity,
            limits,
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_failure: crate::HttpResponseFailureAction::Error,
            on_unsupported: crate::HttpResponseFailureAction::Error,
            on_oversize: crate::HttpResponseFailureAction::Error,
        })
        .unwrap();
        let processing = HttpResponseProcessing::new(
            crate::HttpResponseGate::new(hook, binding, finite_admission),
            None,
            None,
        );
        crate::ForwardingResponseProcessing::new(None, None, Some(processing), None, None).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    async fn assert_hyper_h1_head_only_finite_delivery(
        downstream_method: &str,
        request: &'static [u8],
        source_status: u16,
        source_headers: Vec<HeaderField>,
        source_content: Bytes,
        hook: Arc<dyn crate::HttpResponseHook>,
        expected_status: u16,
    ) {
        let (mut downstream, outcomes, _, _) = tracked_exact_h1_body_with(source_content);
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            source_status,
            source_headers,
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let delivery = Arc::new(Mutex::new(Vec::new()));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method(downstream_method),
            HttpVersion::Http11,
            response_processing_for_hook(
                hook,
                1024,
                crate::HttpResponseFailureAction::Error,
                crate::HttpResponseFailureAction::Error,
                Some(Box::new(FiniteDeliveryObservation(Arc::clone(&delivery)))),
            ),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert!(
            prepared.body().is_end_stream(),
            "head-only finite output must be handed to Hyper as end-of-stream"
        );
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeBodyPublication>()
                .is_some(),
            "head-only finite output must arm terminal delivery against the response head"
        );

        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(1);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client.write_all(request).await.unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        serving.await.unwrap().unwrap();
        let expected_status_line = format!("HTTP/1.1 {expected_status} ");
        assert!(
            wire.starts_with(expected_status_line.as_bytes()),
            "unexpected HTTP response: {}",
            String::from_utf8_lossy(&wire)
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if delivery
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_slice()
                    == [ForwardingDeliveryOutcome::Delivered]
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finite delivery must settle from the exact response-head acknowledgement");
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
    }

    struct CapacityReplaySource(usize, Arc<Mutex<Vec<ForwardingDeliveryOutcome>>>);

    impl crate::HttpResponseSource for CapacityReplaySource {
        fn poll_chunk(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Option<crate::HttpResponseSourceChunk>, crate::HttpResponseSourceError>>
        {
            if self.0 == 0 {
                return Poll::Ready(Ok(None));
            }
            self.0 -= 1;
            Poll::Ready(Ok(Some(crate::HttpResponseSourceChunk::new(vec![
                b'x';
                64
            ]))))
        }
        fn poll_trailers(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Vec<HeaderField>, crate::HttpResponseSourceError>> {
            Poll::Ready(Ok(Vec::new()))
        }
        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.1.lock().unwrap().push(completion.outcome());
        }
    }

    #[tokio::test]
    async fn cancelled_original_publication_releases_prefix_without_downstream_body_poll() {
        let pool = crate::PayloadBudget::new(96).unwrap();
        let admission = crate::HttpResponseAdmission::from_budget(1, pool.clone()).unwrap();
        let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
            representation: BodyRepresentation::CanonicalIdentity,
            limits: crate::HttpResponseLimits::new(256, 256, 512, 256, 0, 0, 1000).unwrap(),
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_capacity: crate::CapacityAction::Continue,
            on_failure: crate::HttpResponseFailureAction::Error,
            on_unsupported: crate::HttpResponseFailureAction::Error,
            on_oversize: crate::HttpResponseFailureAction::Error,
        })
        .unwrap();
        let head = crate::HttpResponseHead::from_forwarding(
            &crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"text/plain")],
            )
            .unwrap(),
        );
        let eligibility = binding.check_eligibility(&head, false).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = crate::HttpResponseGate::new(
            Arc::new(RetainResponseHook(calls.clone())),
            binding,
            admission,
        );
        let cancellation = ForwardingCancellation::new();
        let cancel = cancellation.clone();
        let (response, received) = tokio::sync::oneshot::channel();
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let source_outcomes = outcomes.clone();
        let task = tokio::spawn(async move {
            let mut sink = ProcessedResponseSink {
                response: Some(response),
                opaque_owner: None,
                downstream_method: method("GET"),
                downstream_version: HttpVersion::Http11,
                stream_cancellation: None,
            };
            gate.process(
                eligibility,
                crate::SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(CapacityReplaySource(2, source_outcomes)),
                Arc::new(TestClock(AtomicU64::new(1))),
                Arc::new(cancel),
                None,
                None,
                &mut sink,
            )
            .await
        });
        let mut response = received.await.unwrap().unwrap();
        assert!(
            pool.used_bytes() > 0,
            "response storage remains retained before cancellation"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        cancellation.cancel();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert_eq!(
            pool.used_bytes(),
            0,
            "unpolled downstream must not retain cancelled source"
        );
        let Some(ResponseSource::Original(source)) = response.body_mut().source.as_mut() else {
            panic!("original response expected")
        };
        assert!(source.cancelled.is_cancelled());
        assert!(source.response.lock().unwrap().is_none());
        assert_eq!(
            *outcomes.lock().unwrap(),
            [ForwardingDeliveryOutcome::DownstreamCancelled]
        );
        drop(response);
        assert_eq!(outcomes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cancelled_selected_publication_revokes_queue_but_retains_transport_charge() {
        for emit_chunk in [false, true] {
            let pool = crate::PayloadBudget::new(1024).unwrap();
            let admission = crate::HttpResponseAdmission::from_budget(1, pool.clone()).unwrap();
            let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
                representation: BodyRepresentation::CanonicalIdentity,
                limits: crate::HttpResponseLimits::new(256, 256, 512, 256, 0, 0, 1000).unwrap(),
                entity_decoders: None,
                allow_integrity_mutation: false,
                streaming_media_types: vec!["text/event-stream".to_owned()],
                on_capacity: crate::CapacityAction::Continue,
                on_failure: crate::HttpResponseFailureAction::Error,
                on_unsupported: crate::HttpResponseFailureAction::Error,
                on_oversize: crate::HttpResponseFailureAction::Error,
            })
            .unwrap();
            let head = crate::HttpResponseHead::from_forwarding(
                &crate::ForwardingResponseHead::ordinary(
                    HttpVersion::Http11,
                    200,
                    vec![field("content-type", b"text/plain")],
                )
                .unwrap(),
            );
            let eligibility = binding.check_eligibility(&head, false).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let gate = crate::HttpResponseGate::new(
                Arc::new(RetainResponseHook(calls.clone())),
                binding,
                admission,
            );
            let cancellation = ForwardingCancellation::new();
            let cancel = cancellation.clone();
            let (response, received) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let mut sink = ProcessedResponseSink {
                    response: Some(response),
                    opaque_owner: None,
                    downstream_method: method("GET"),
                    downstream_version: HttpVersion::Http11,
                    stream_cancellation: None,
                };
                gate.process(
                    eligibility,
                    crate::SourceAttemptId::upstream(1).unwrap(),
                    HttpVersion::Http11,
                    Box::new(CapacityReplaySource(2, Arc::new(Mutex::new(Vec::new())))),
                    Arc::new(TestClock(AtomicU64::new(1))),
                    Arc::new(cancel),
                    None,
                    None,
                    &mut sink,
                )
                .await
            });
            let mut response = received.await.unwrap().unwrap();
            assert!(
                pool.used_bytes() > 0,
                "response storage remains retained before cancellation"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let source = response.body_mut().source.as_mut().unwrap();
            let emitted = if emit_chunk {
                let ResponseSource::Processed(processed) = source else {
                    panic!("selected source expected")
                };
                processed.publication.written();
                Some(poll_fn(|cx| source.poll_data(cx)).await.unwrap().unwrap())
            } else {
                None
            };
            cancellation.cancel();
            assert!(
                tokio::time::timeout(Duration::from_secs(1), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_err()
            );
            assert_eq!(
                pool.used_bytes(),
                if emit_chunk { 128 } else { 0 },
                "only an already emitted allocation may remain charged"
            );
            let Some(ResponseSource::Processed(source)) = response.body_mut().source.as_mut()
            else {
                panic!("original response expected")
            };
            assert!(source.cancelled.is_cancelled());
            assert!(source.queued.lock().unwrap().is_none());
            assert!(
                poll_fn(|cx| response.body_mut().source.as_mut().unwrap().poll_data(cx))
                    .await
                    .is_err()
            );
            drop(emitted);
            assert_eq!(pool.used_bytes(), 0);
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum FinitePublication {
        Selected,
        Original,
        Bounded,
    }

    /// Returns the source body, source head and processing that select one
    /// finite publication path.
    fn finite_publication_source(
        publication: FinitePublication,
    ) -> (
        Bytes,
        ForwardingResponseHead,
        crate::ForwardingResponseProcessing,
    ) {
        let declared = vec![
            field("content-length", b"6"),
            field("content-type", b"text/plain"),
        ];
        match publication {
            FinitePublication::Selected => (
                Bytes::from_static(b"secret"),
                ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, declared).unwrap(),
                response_processing(Arc::new(AtomicUsize::new(0))),
            ),
            // An undeclared oversize body fails open to the original stream,
            // which is only published under its source version.
            FinitePublication::Original => (
                Bytes::from_static(b"complete"),
                ForwardingResponseHead::ordinary(
                    HttpVersion::Http2,
                    200,
                    vec![field("content-type", b"text/plain")],
                )
                .unwrap(),
                response_processing_with(
                    Arc::new(AtomicUsize::new(0)),
                    4,
                    crate::HttpResponseFailureAction::Continue,
                    crate::HttpResponseFailureAction::Continue,
                ),
            ),
            // A replacement beyond queue capacity uses the bounded fallback.
            FinitePublication::Bounded => {
                let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
                    representation: BodyRepresentation::CanonicalIdentity,
                    limits: crate::HttpResponseLimits::new(64, 64, 128, 20_000, 0, 0, 1000)
                        .unwrap(),
                    entity_decoders: None,
                    allow_integrity_mutation: false,
                    streaming_media_types: vec!["text/event-stream".to_owned()],
                    on_capacity: crate::CapacityAction::Continue,
                    on_failure: crate::HttpResponseFailureAction::Deny,
                    on_unsupported: crate::HttpResponseFailureAction::Error,
                    on_oversize: crate::HttpResponseFailureAction::Error,
                })
                .unwrap();
                let gate = crate::HttpResponseGate::new(
                    Arc::new(CapacityReplacementHook),
                    binding,
                    crate::HttpResponseAdmission::new(1, 64).unwrap(),
                );
                (
                    Bytes::from_static(b"secret"),
                    ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, declared).unwrap(),
                    crate::ForwardingResponseProcessing::new(
                        None,
                        None,
                        Some(HttpResponseProcessing::new(gate, None, None)),
                        None,
                        None,
                    )
                    .unwrap(),
                )
            }
        }
    }

    async fn finite_h2_response(
        publication: FinitePublication,
        stream: &H2StreamCancellation,
    ) -> Response<DownstreamResponseBody> {
        let (bytes, head, processing) = finite_publication_source(publication);
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(bytes);
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("forwarding body required");
        };
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        stream
            .scope(processed_forwarded_response(
                response,
                Box::new(()),
                &method("GET"),
                HttpVersion::Http2,
                processing,
                Arc::new(TestClock(AtomicU64::new(0))),
                ForwardingCancellation::new(),
            ))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn finite_processed_h2_response_owns_its_stream_cancellation() {
        for publication in [
            FinitePublication::Selected,
            FinitePublication::Original,
            FinitePublication::Bounded,
        ] {
            let stream = H2StreamCancellation::test();
            let unaffected = H2StreamCancellation::test();
            let response = finite_h2_response(publication, &stream).await;
            assert!(!stream.is_cancelled());
            // Dropping the unfinished body uses the existing stream reset path.
            drop(response);
            assert!(
                stream.is_cancelled(),
                "{publication:?}: the publisher lost its dispatch task's stream capability"
            );
            assert!(!unaffected.is_cancelled());
        }
    }

    #[tokio::test]
    async fn hyper_h2_finite_processed_delivery_does_not_reset_its_stream() {
        for (publication, expected) in [
            (FinitePublication::Selected, b"secret".to_vec()),
            (FinitePublication::Original, b"complete".to_vec()),
            (FinitePublication::Bounded, vec![b'R'; 20_000]),
        ] {
            let served_stream = Arc::new(Mutex::new(None));
            let service_stream = Arc::clone(&served_stream);
            let service = service_fn(move |_request| {
                let service_stream = Arc::clone(&service_stream);
                async move {
                    let stream = H2StreamCancellation::current()
                        .expect("the stream executor scopes each request");
                    *service_stream.lock().unwrap() = Some(stream.clone());
                    Ok::<_, Infallible>(finite_h2_response(publication, &stream).await)
                }
            });
            let (executor, mut stream_tasks) =
                crate::h2_stream_cancellation::H2StreamExecutor::new();
            let (client_io, server_io) = tokio::io::duplex(512);
            let serving = tokio::spawn(async move {
                hyper::server::conn::http2::Builder::new(executor)
                    .serve_connection(TokioIo::new(server_io), service)
                    .await
            });
            let (mut sender, connection) =
                hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .handshake(TokioIo::new(client_io))
                    .await
                    .unwrap();
            let connection = tokio::spawn(connection);
            let received = sender
                .send_request(
                    Request::builder()
                        .version(Version::HTTP_2)
                        .uri("https://runtime.test/")
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(received.status(), 200);
            let bytes =
                tokio::time::timeout(Duration::from_secs(3), received.into_body().collect())
                    .await
                    .expect("the finite response did not finish")
                    .expect("a delivered finite response must not be reset")
                    .to_bytes();
            assert_eq!(&bytes[..], &expected[..], "{publication:?}");

            // The gate task observes the transport's delivery acknowledgement
            // and only then releases its hold on the stream.
            // Finish the stream owner before checking the completed body did
            // not invoke its abandonment reset path.
            stream_tasks.shutdown_and_join().await.unwrap();
            let stream = served_stream.lock().unwrap().take().unwrap();
            assert!(
                !stream.is_cancelled(),
                "{publication:?}: a delivered response must not reset its stream"
            );
            drop(sender);
            connection.abort();
            serving.abort();
        }
    }

    struct CapacityReplacementHook;

    impl crate::HttpResponseHook for CapacityReplacementHook {
        fn process<'a>(
            &'a self,
            _control: crate::HttpResponseControl<'a>,
            unit: crate::HttpResponseUnit<'a>,
        ) -> crate::BoxFuture<'a, crate::HttpResponseDecision> {
            Box::pin(async move {
                crate::HttpResponseDecision::Continue(crate::HttpResponseContent::Replace(
                    crate::HttpResponseReplacement::new(
                        unit.revision(),
                        crate::processing_payload::test_payload(vec![b'R'; 20_000]),
                    ),
                ))
            })
        }
    }

    #[tokio::test]
    async fn hyper_h1_capacity_fallback_publishes_large_accepted_replacement_with_bounded_queue() {
        let (mut downstream, outcomes, _, _) =
            tracked_exact_h1_body_with(Bytes::from_static(b"secret"));
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("forwarded source required")
        };
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-length", b"6"),
                    field("content-type", b"text/plain"),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let admission = crate::HttpResponseAdmission::new(1, 64).unwrap();
        let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
            representation: BodyRepresentation::CanonicalIdentity,
            limits: crate::HttpResponseLimits::new(64, 64, 128, 20_000, 0, 0, 1000).unwrap(),
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_capacity: crate::CapacityAction::Continue,
            on_failure: crate::HttpResponseFailureAction::Deny,
            on_unsupported: crate::HttpResponseFailureAction::Error,
            on_oversize: crate::HttpResponseFailureAction::Error,
        })
        .unwrap();
        let processing = crate::ForwardingResponseProcessing::new(
            None,
            None,
            Some(HttpResponseProcessing::new(
                crate::HttpResponseGate::new(Arc::new(CapacityReplacementHook), binding, admission),
                None,
                None,
            )),
            None,
            None,
        )
        .unwrap();
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(1))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(512);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        serving.await.unwrap().unwrap();
        let boundary = wire
            .windows(4)
            .position(|value| value == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert!(wire.starts_with(b"HTTP/1.1 200 "));
        assert_eq!(&wire[boundary..], vec![b'R'; 20_000]);
        assert!(!wire.windows(6).any(|value| value == b"secret"));
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
    }

    #[tokio::test]
    async fn hyper_h2_capacity_fallback_publishes_large_accepted_replacement_with_bounded_queue() {
        let (mut downstream, outcomes, _, _) =
            tracked_exact_h1_body_with(Bytes::from_static(b"secret"));
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("forwarded source required")
        };
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-length", b"6"),
                    field("content-type", b"text/plain"),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let admission = crate::HttpResponseAdmission::new(1, 64).unwrap();
        let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
            representation: BodyRepresentation::CanonicalIdentity,
            limits: crate::HttpResponseLimits::new(64, 64, 128, 20_000, 0, 0, 1000).unwrap(),
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_capacity: crate::CapacityAction::Continue,
            on_failure: crate::HttpResponseFailureAction::Deny,
            on_unsupported: crate::HttpResponseFailureAction::Error,
            on_oversize: crate::HttpResponseFailureAction::Error,
        })
        .unwrap();
        let processing = crate::ForwardingResponseProcessing::new(
            None,
            None,
            Some(HttpResponseProcessing::new(
                crate::HttpResponseGate::new(Arc::new(CapacityReplacementHook), binding, admission),
                None,
                None,
            )),
            None,
            None,
        )
        .unwrap();
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http2,
            processing,
            Arc::new(TestClock(AtomicU64::new(1))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(512);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let received = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(received.status(), 200);
        assert_eq!(received.headers()["content-length"], "20000");
        let bytes = tokio::time::timeout(Duration::from_secs(3), received.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(&bytes[..], vec![b'R'; 20_000]);
        assert!(!bytes.windows(6).any(|value| value == b"secret"));
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        drop(sender);
        connection.abort();
        serving.abort();
    }

    async fn assert_h2_retained_processed_response(exhaust_count: bool) {
        let (mut downstream, outcomes, _, _) =
            tracked_exact_h1_body_with(Bytes::from_static(b"secret"));
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("forwarded source required")
        };
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-length", b"6"),
                    field("content-type", b"text/plain"),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let admission = crate::HttpResponseAdmission::new(1, 65536).unwrap();
        let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
            representation: BodyRepresentation::CanonicalIdentity,
            limits: crate::HttpResponseLimits::new(64, 64, 128, 20_000, 0, 0, 1000).unwrap(),
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_capacity: crate::CapacityAction::Continue,
            on_failure: crate::HttpResponseFailureAction::Deny,
            on_unsupported: crate::HttpResponseFailureAction::Error,
            on_oversize: crate::HttpResponseFailureAction::Error,
        })
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let finite = HttpResponseProcessing::new(
            crate::HttpResponseGate::new(
                Arc::new(RetainResponseHook(calls.clone())),
                binding,
                admission,
            ),
            None,
            None,
        );
        let _held = exhaust_count.then(|| finite.try_admit().unwrap());
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, Some(finite), None, None).unwrap();
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http2,
            processing,
            Arc::new(TestClock(AtomicU64::new(1))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(512);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let received = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(received.status(), 200);
        assert_eq!(received.headers()["content-length"], "6");
        let bytes = tokio::time::timeout(Duration::from_secs(3), received.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(&bytes[..], b"secret");
        assert_eq!(calls.load(Ordering::SeqCst), usize::from(!exhaust_count));
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        drop(sender);
        connection.abort();
        serving.abort();
    }

    #[tokio::test]
    async fn hyper_h2_processed_retain_finishes_without_reset_after_data_ack() {
        assert_h2_retained_processed_response(false).await;
    }
    #[tokio::test]
    async fn finite_count_capacity_passes_through_cross_version_response() {
        assert_h2_retained_processed_response(true).await;
    }

    #[tokio::test]
    async fn hyper_h1_head_retain_completes_finite_delivery_from_response_head() {
        let calls = Arc::new(AtomicUsize::new(0));
        assert_hyper_h1_head_only_finite_delivery(
            "HEAD",
            b"HEAD / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n",
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/plain"),
            ],
            Bytes::new(),
            Arc::new(RetainResponseHook(Arc::clone(&calls))),
            200,
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn hyper_h1_body_forbidden_statuses_complete_finite_delivery_from_response_head() {
        for status in [204, 304] {
            let calls = Arc::new(AtomicUsize::new(0));
            assert_hyper_h1_head_only_finite_delivery(
                "GET",
                b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n",
                status,
                Vec::new(),
                Bytes::new(),
                Arc::new(RetainResponseHook(Arc::clone(&calls))),
                status,
            )
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn hyper_h1_empty_replacement_completes_finite_delivery_from_response_head() {
        let calls = Arc::new(AtomicUsize::new(0));
        assert_hyper_h1_head_only_finite_delivery(
            "GET",
            b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n",
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/plain"),
            ],
            Bytes::from_static(b"original"),
            Arc::new(HeadOnlyResponseHook {
                calls: Arc::clone(&calls),
                decision: HeadOnlyResponseDecision::Replace,
            }),
            200,
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn hyper_h1_empty_synthesis_completes_finite_delivery_from_response_head() {
        let calls = Arc::new(AtomicUsize::new(0));
        assert_hyper_h1_head_only_finite_delivery(
            "GET",
            b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n",
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/plain"),
            ],
            Bytes::from_static(b"original"),
            Arc::new(HeadOnlyResponseHook {
                calls: Arc::clone(&calls),
                decision: HeadOnlyResponseDecision::Synthesize,
            }),
            403,
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn scripted_body(
        supports_trailers: bool,
        content_length: Option<u64>,
        data: Vec<Result<Option<&'static [u8]>, RuntimeError>>,
        trailers: Result<Option<HeaderMap>, RuntimeError>,
        cancellation: Option<H2StreamCancellation>,
        owner: Option<OpaqueResponseOwner>,
    ) -> DownstreamResponseBody {
        DownstreamResponseBody::streaming(
            ResponseSource::Scripted(ScriptedSource {
                data: data
                    .into_iter()
                    .map(|item| item.map(|bytes| bytes.map(Bytes::from_static)))
                    .collect(),
                trailers: Some(trailers),
            }),
            supports_trailers,
            !supports_trailers,
            content_length,
            cancellation,
            owner,
        )
    }

    async fn assert_nonwritable_h1_response_remains_unpublished(body: DownstreamResponseBody) {
        let starts = Arc::new(AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let first_byte = DownstreamFirstByte::new(Arc::new(move || {
            observed_starts.fetch_add(1, Ordering::SeqCst);
        }));
        let (terminal_completion, terminal_completed) = tokio::sync::oneshot::channel();
        let terminal_state = QueuedSegmentState::new(first_byte.clone(), terminal_completion);
        let body_publication = DownstreamBodyPublication::new(true);
        body_publication.register_terminal(QueuedSegmentLease::new(terminal_state));

        let mut response = Response::new(body);
        response
            .extensions_mut()
            .insert(first_byte.hyper_response_extension());
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });

        let result = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(NonWritableHttp1::new()), service)
            .await;
        assert!(result.is_err());
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(!first_byte.has_been_written());
        drop(body_publication);
        assert!(terminal_completed.await.is_err());
    }

    #[tokio::test]
    async fn nonwritable_h1_empty_finite_response_is_not_published() {
        let body = scripted_body(false, Some(0), vec![Ok(None)], Ok(None), None, None);
        assert_nonwritable_h1_response_remains_unpublished(body).await;
    }

    #[tokio::test]
    async fn nonwritable_h1_trailered_finite_response_is_not_published() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-end", HeaderValue::from_static("ok"));
        let body = scripted_body(true, None, vec![Ok(None)], Ok(Some(trailers)), None, None);
        assert_nonwritable_h1_response_remains_unpublished(body).await;
    }

    fn poll_data(
        body: &mut DownstreamResponseBody,
    ) -> Poll<Option<Result<DownstreamBodyChunk, RuntimeError>>> {
        Pin::new(body).poll_data_chunk(&mut Context::from_waker(std::task::Waker::noop()))
    }

    #[test]
    fn h1_content_length_undershoot_fails() {
        let mut body = scripted_body(
            false,
            Some(2),
            vec![Ok(Some(b"a")), Ok(None)],
            Ok(None),
            None,
            None,
        );
        assert!(matches!(poll_data(&mut body), Poll::Ready(Some(Ok(_)))));
        assert!(matches!(
            poll_data(&mut body),
            Poll::Ready(Some(Err(RuntimeError::InvalidInput)))
        ));
    }

    #[test]
    fn h1_content_length_overshoot_fails_before_final_chunk_publication() {
        let mut body = scripted_body(
            false,
            Some(1),
            vec![Ok(Some(b"a")), Ok(Some(b"b")), Ok(None)],
            Ok(None),
            None,
            None,
        );
        assert!(matches!(
            poll_data(&mut body),
            Poll::Ready(Some(Err(RuntimeError::InvalidInput)))
        ));
    }

    #[test]
    fn h1_final_chunk_waits_for_eof_and_trailer_validation() {
        let mut body = scripted_body(
            false,
            Some(1),
            vec![Ok(Some(b"a")), Ok(None)],
            Err(RuntimeError::ServiceFailure),
            None,
            None,
        );
        assert!(matches!(
            poll_data(&mut body),
            Poll::Ready(Some(Err(RuntimeError::ServiceFailure)))
        ));
    }

    #[tokio::test]
    async fn h1_exact_final_chunk_completes_with_tracked_downstream_delivery() {
        let (mut body, outcomes, aborts, abandons) = tracked_exact_h1_body();

        let mut final_chunk = tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|context| Pin::new(&mut body).poll_data_chunk(context)),
        )
        .await
        .expect("exact-length validation must not wait for its own delivery guard")
        .expect("the exact-length response has a final chunk")
        .expect("the final chunk is valid");
        assert_eq!(final_chunk.chunk(), b"complete");
        assert!(body.is_end_stream());
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "terminal success must wait for full final-chunk consumption"
        );
        final_chunk.advance(final_chunk.remaining());
        drop(final_chunk);
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn h1_partial_final_chunk_drop_cancels_before_delivery_guard_release() {
        let (mut body, outcomes, aborts, abandons) = tracked_exact_h1_body();
        let final_chunk = tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|context| Pin::new(&mut body).poll_data_chunk(context)),
        )
        .await
        .expect("exact-length validation must publish the tracked final chunk")
        .expect("the exact-length response has a final chunk")
        .expect("the final chunk is valid");

        drop(final_chunk);
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Cancelled).await;
        assert_ne!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn hyper_h1_partial_final_chunk_cancels_terminal_ownership() {
        const BODY_BYTES: usize = 128 * 1_024;
        let (body, outcomes, aborts, abandons) =
            tracked_exact_h1_body_with(Bytes::from(vec![b'x'; BODY_BYTES]));
        let mut response = Response::new(body);
        *response.status_mut() = StatusCode::OK;
        *response.version_mut() = Version::HTTP_11;
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("131072"));
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move {
                Ok::<_, Infallible>(
                    response
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                        .expect("the wire test serves exactly one response"),
                )
            }
        });
        let (mut client, server) = tokio::io::duplex(1);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        let mut byte = [0_u8; 1];
        tokio::time::timeout(Duration::from_secs(1), async {
            while !wire.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).await.unwrap();
                wire.push(byte[0]);
            }
            client.read_exact(&mut byte).await.unwrap();
            wire.push(byte[0]);
        })
        .await
        .expect("the peer must receive the response head and one body byte");
        assert!(wire.ends_with(b"\r\n\r\nx"));
        drop(client);

        assert!(serving.await.unwrap().is_err());
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Cancelled).await;
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn hyper_h1_partial_head_write_crosses_before_delivery_failure() {
        let starts = Arc::new(AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let first_byte = DownstreamFirstByte::new(Arc::new(move || {
            observed_starts.fetch_add(1, Ordering::SeqCst);
        }));
        let (delivery, delivered) = tokio::sync::oneshot::channel();
        let body_publication = DownstreamBodyPublication::new(true);
        let body = DownstreamResponseBody::streaming(
            ResponseSource::Processed(ProcessedSource {
                queued: Arc::new(Mutex::new(Some(ProcessedQueue {
                    content: Some(Bytes::from(vec![b'x'; 128 * 1_024])),
                    trailers: Some(Vec::new()),
                    _charge: None,
                }))),
                cancelled: ForwardingCancellation::new(),
                publication: first_byte.clone(),
                delivery: Some(delivery),
                body_publication: body_publication.clone(),
            }),
            false,
            true,
            Some(128 * 1_024),
            None,
            None,
        );
        let mut response = Response::new(body);
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("131072"));
        response
            .extensions_mut()
            .insert(first_byte.hyper_response_extension());
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(1);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while starts.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        drop(client);
        assert!(serving.await.unwrap().is_err());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), delivered)
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn hyper_h1_terminal_ack_waits_for_last_trailer_byte() {
        let first_byte = DownstreamFirstByte::new(Arc::new(|| {}));
        let (delivery, mut delivered) = tokio::sync::oneshot::channel();
        let body_publication = DownstreamBodyPublication::new(true);
        let body = DownstreamResponseBody::streaming(
            ResponseSource::Processed(ProcessedSource {
                queued: Arc::new(Mutex::new(Some(ProcessedQueue {
                    content: None,
                    trailers: Some(vec![b"x-end: ok\r\n".to_vec()]),
                    _charge: None,
                }))),
                cancelled: ForwardingCancellation::new(),
                publication: first_byte.clone(),
                delivery: Some(delivery),
                body_publication: body_publication.clone(),
            }),
            true,
            true,
            None,
            None,
            None,
        );
        let mut response = Response::new(body);
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        response
            .extensions_mut()
            .insert(first_byte.hyper_response_extension());
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(1);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut delivered)
                .await
                .is_err(),
            "terminal delivery must wait for the encoded trailer's last socket byte"
        );
        let mut wire = Vec::new();
        let mut byte = [0_u8; 1];
        let terminal_read = tokio::time::timeout(Duration::from_secs(1), async {
            while !wire.ends_with(b"x-end: ok\r\n\r\n") {
                client.read_exact(&mut byte).await.unwrap();
                wire.push(byte[0]);
            }
        })
        .await;
        assert!(
            terminal_read.is_ok(),
            "the peer must receive the complete terminal trailer block: {:?}",
            String::from_utf8_lossy(&wire)
        );
        assert!(
            wire.windows(b"x-end: ok".len())
                .any(|window| window == b"x-end: ok")
        );
        tokio::time::timeout(Duration::from_secs(1), &mut delivered)
            .await
            .unwrap()
            .unwrap();
        drop(client);
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn eligible_forwarding_response_uses_concrete_held_head_adapter() {
        let (mut downstream, _, _, _) = tracked_exact_h1_body();
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/plain"),
            ],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            response_processing(Arc::clone(&hook_calls)),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();

        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeResponsePublication>()
                .is_some()
        );
        assert!(!prepared.body().is_end_stream());
        drop(prepared);
    }

    #[tokio::test]
    async fn finite_synthesis_reports_local_canonical_exchange_delivery() {
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let observation = crate::forwarding_resources::SharedForwardingObservation::new(Box::new(
            DeliveryObservation(Arc::clone(&deliveries)),
        ));
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with_observation(
            Bytes::from_static(b"complete"),
            Some(observation),
        );
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-length", b"8")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let pool_bytes = 16 * 1024 * 1024;
        let processing = response_processing_with_shared_admission(
            Arc::new(SynthesizeResponseHook),
            crate::HttpResponseAdmission::new(1, pool_bytes).unwrap(),
        );

        let response = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        assert!(wire.ends_with(b"blocked"));
        serving.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while deliveries.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            *deliveries.lock().unwrap(),
            ["delivery:Delivered:Local".to_owned()]
        );
    }

    #[tokio::test]
    async fn rejected_fail_open_original_reports_one_local_exchange_delivery() {
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let observation = crate::forwarding_resources::SharedForwardingObservation::new(Box::new(
            DeliveryObservation(Arc::clone(&deliveries)),
        ));
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with_observation(
            Bytes::from_static(b"oversize"),
            Some(observation.clone()),
        );
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        // The upstream attempt answered over HTTP/2 while the downstream
        // exchange is HTTP/1.1, so the listener rejects the fail-open original
        // before taking ownership of its delivery.
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http2,
            200,
            vec![field("content-type", b"text/plain")],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let finite = Arc::new(Mutex::new(Vec::new()));
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let error = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            response_processing_with_observation(
                Arc::clone(&hook_calls),
                4,
                crate::HttpResponseFailureAction::Continue,
                crate::HttpResponseFailureAction::Continue,
                Some(Box::new(FiniteProvenanceObservation(Arc::clone(&finite)))),
            ),
            Arc::clone(&clock),
            ForwardingCancellation::new(),
        )
        .await;
        assert!(matches!(error, Err(RuntimeError::ServiceFailure)));
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);

        // The listener selects a local response in place of the rejected
        // original; only that response reports the exchange terminal.
        let terminal = local_response_terminal(
            ForwardingLocalResponse::selected(500),
            clock,
            Some(observation),
        );
        let mut local = empty_response(StatusCode::INTERNAL_SERVER_ERROR, HttpVersion::Http11);
        retain_forwarding_terminal(&mut local, terminal);
        let local = Arc::new(Mutex::new(Some(local)));
        let service = service_fn(move |_request| {
            let local = Arc::clone(&local);
            async move { Ok::<_, Infallible>(local.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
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
        assert!(wire.starts_with(b"HTTP/1.1 500 "));
        tokio::time::timeout(Duration::from_secs(1), async {
            while deliveries.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            *deliveries.lock().unwrap(),
            ["local:500", "delivery:Delivered:Local"]
        );
        assert_eq!(
            *finite
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            ["view:NotPublished:Local"]
        );
    }

    #[tokio::test]
    async fn normal_source_terminal_cancellation_does_not_cancel_held_finite_gate() {
        let bytes = Bytes::from_static(b"complete");
        let source = TestBody::from(bytes.clone());
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let preparation = ForwardingResponseBody::prepare(
            &source,
            forwarding_response_policy(u64::try_from(bytes.len()).unwrap()),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let source_cancellation = ForwardingCancellation::new();
        let forwarded = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            source_cancellation.clone(),
            ForwardingTerminalOwner::new(CancellingCompletedTerminal {
                cancellation: Some(source_cancellation.clone()),
            }),
            None,
            Some(Box::new(RecordingDownstreamAbort(Arc::new(
                AtomicUsize::new(0),
            )))),
        );
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-length", b"8")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(forwarded),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let pool_bytes = 16 * 1024 * 1024;
        let processing = response_processing_with_shared_admission(
            Arc::new(RetainAfterSourceTerminalCancellation {
                calls: Arc::clone(&calls),
                source_cancellation: source_cancellation.clone(),
            }),
            crate::HttpResponseAdmission::new(1, pool_bytes).unwrap(),
        );

        let prepared = tokio::time::timeout(
            Duration::from_secs(1),
            processed_forwarded_response(
                response,
                Box::new(()),
                &method("GET"),
                HttpVersion::Http11,
                processing,
                clock,
                source_cancellation.clone(),
            ),
        )
        .await
        .expect("the independently held finite gate must complete")
        .expect("normal source-terminal cleanup must not reject the response");

        assert!(source_cancellation.is_cancelled());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(prepared.status(), StatusCode::OK);
        assert_eq!(prepared.headers().get(CONTENT_LENGTH).unwrap(), "8");
        drop(prepared);
    }

    #[tokio::test]
    async fn head_response_is_observed_by_the_selected_finite_gate() {
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(Bytes::new());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/event-stream"),
            ],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("HEAD"),
            HttpVersion::Http11,
            response_processing(Arc::clone(&hook_calls)),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();

        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert_eq!(prepared.headers().get(CONTENT_LENGTH).unwrap(), "8");
        drop(prepared);
    }

    #[tokio::test]
    async fn body_forbidden_status_is_observed_by_the_selected_finite_gate() {
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(Bytes::new());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(HttpVersion::Http11, 204, Vec::new()).unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            response_processing(Arc::clone(&hook_calls)),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();

        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert_eq!(prepared.status(), StatusCode::NO_CONTENT);
        drop(prepared);
    }

    #[tokio::test]
    async fn dropping_held_finite_head_cancels_hook_and_releases_count_and_storage() {
        let pool_bytes = 16 * 1024 * 1024;
        let finite_admission = crate::HttpResponseAdmission::new(1, pool_bytes).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_cancellation = Arc::new(Mutex::new(None));
        let processing = response_processing_with_shared_admission(
            Arc::new(PendingResponseHook {
                calls: Arc::clone(&calls),
                cancellation: Arc::clone(&hook_cancellation),
            }),
            finite_admission.clone(),
        );
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(Bytes::from_static(b"held"));
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-length", b"4")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let preparation = tokio::spawn(async move {
            processed_forwarded_response(
                response,
                Box::new(()),
                &method("GET"),
                HttpVersion::Http11,
                processing,
                Arc::new(TestClock(AtomicU64::new(0))),
                ForwardingCancellation::new(),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        preparation.abort();
        let _ = preparation.await;
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let cancelled = hook_cancellation
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    .is_some_and(ForwardingCancellation::is_cancelled);
                if cancelled {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping the held-head future must cancel the active hook");

        let retry_calls = Arc::new(AtomicUsize::new(0));
        let retry_processing = response_processing_with_shared_admission(
            Arc::new(RetainResponseHook(Arc::clone(&retry_calls))),
            finite_admission,
        );
        let (mut retry_body, _, _, _) = tracked_exact_h1_body_with(Bytes::from_static(b"next"));
        let ResponseSource::Forwarded(retry_body) = retry_body.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let retry_response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-length", b"4")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*retry_body),
        );
        let prepared = processed_forwarded_response(
            retry_response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            retry_processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .expect("finite count and storage must be reusable immediately");
        assert_eq!(retry_calls.load(Ordering::SeqCst), 1);
        drop(prepared);
    }

    #[tokio::test]
    async fn selected_grpc_response_is_relayed_with_full_delivery_handoff() {
        let envelope = Bytes::from_static(b"\0\0\0\0\x03abc");
        let (mut downstream, outcomes, aborts, abandons) =
            tracked_exact_h1_body_with(envelope.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![
                field("content-length", envelope.len().to_string().as_bytes()),
                field("content-type", b"application/grpc"),
            ],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            stream_processing(Arc::clone(&calls), false),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert!(prepared.headers().get(CONTENT_LENGTH).is_none());
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeBodyPublication>()
                .is_some()
        );
        let mut chunk = poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.chunk(), envelope.as_ref());
        chunk.advance(chunk.remaining());
        drop(chunk);
        assert!(
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
                .await
                .is_none()
        );
        let _ = poll_fn(|context| {
            hyper::body::Http1OrderedBody::poll_http1_ordered_trailers(
                Pin::new(prepared.body_mut()),
                context,
            )
        })
        .await
        .unwrap();
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn grpc_relay_survives_normal_source_terminal_cancellation() {
        let envelope = Bytes::from_static(b"\0\0\0\0\x03abc");
        let (body, source_cancellation) = body_with_terminal_source_cancellation(envelope.clone());
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-length", envelope.len().to_string().as_bytes()),
                    field("content-type", b"application/grpc"),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(body),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            stream_processing(Arc::clone(&calls), false),
            Arc::new(TestClock(AtomicU64::new(0))),
            source_cancellation.clone(),
        )
        .await
        .unwrap();

        let mut chunk = tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context)),
        )
        .await
        .expect("the active gRPC relay must publish its retained message")
        .expect("the active gRPC response contains one message")
        .expect("the retained gRPC message is valid");
        assert_eq!(chunk.chunk(), envelope.as_ref());
        chunk.advance(chunk.remaining());
        drop(chunk);
        assert!(
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
                .await
                .is_none()
        );
        let _ = poll_fn(|context| {
            hyper::body::Http1OrderedBody::poll_http1_ordered_trailers(
                Pin::new(prepared.body_mut()),
                context,
            )
        })
        .await
        .unwrap();
        assert!(source_cancellation.is_cancelled());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn selected_grpc_denial_records_failed_not_cancelled() {
        let envelope = Bytes::from_static(b"\0\0\0\0\x03abc");
        let (mut downstream, outcomes, _, _) = tracked_exact_h1_body_with(envelope.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![field("content-type", b"application/grpc")],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            stream_processing(Arc::clone(&calls), true),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert!(
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
                .await
                .unwrap()
                .is_err()
        );
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Failed).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn selected_sse_response_reconstructs_and_forwards_the_event() {
        let source = Bytes::from_static(b"event: update\r\ndata: hello\r\n\r\n");
        let (mut downstream, outcomes, _, _) = tracked_exact_h1_body_with(source.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            503,
            vec![field("content-type", b"text/event-stream")],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            sse_processing(Arc::clone(&calls)),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(prepared.status(), StatusCode::SERVICE_UNAVAILABLE);
        let mut chunk = poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.chunk(), b"event:update\ndata:hello\n\n");
        chunk.advance(chunk.remaining());
        drop(chunk);
        assert!(
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
                .await
                .is_none()
        );
        let _ = poll_fn(|context| {
            hyper::body::Http1OrderedBody::poll_http1_ordered_trailers(
                Pin::new(prepared.body_mut()),
                context,
            )
        })
        .await
        .unwrap();
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sse_relay_survives_normal_source_terminal_cancellation() {
        let source = Bytes::from_static(b"event: update\r\ndata: hello\r\n\r\n");
        let (body, source_cancellation) = body_with_terminal_source_cancellation(source);
        let response = ForwardingResponse::from_state(
            crate::ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"text/event-stream")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(body),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            sse_processing(Arc::clone(&calls)),
            Arc::new(TestClock(AtomicU64::new(0))),
            source_cancellation.clone(),
        )
        .await
        .unwrap();

        let mut chunk = tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context)),
        )
        .await
        .expect("the active SSE relay must publish its retained event")
        .expect("the active SSE response contains one event")
        .expect("the retained SSE event is valid");
        assert_eq!(chunk.chunk(), b"event:update\ndata:hello\n\n");
        chunk.advance(chunk.remaining());
        drop(chunk);
        assert!(
            poll_fn(|context| Pin::new(prepared.body_mut()).poll_data_chunk(context))
                .await
                .is_none()
        );
        let _ = poll_fn(|context| {
            hyper::body::Http1OrderedBody::poll_http1_ordered_trailers(
                Pin::new(prepared.body_mut()),
                context,
            )
        })
        .await
        .unwrap();
        assert!(source_cancellation.is_cancelled());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    async fn assert_unmatched_streaming_selector_passes_through(
        processing: crate::ForwardingResponseProcessing,
        hook_calls: &AtomicUsize,
    ) {
        let (mut downstream, _, _, _) = tracked_exact_h1_body();
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"application/json"),
            ],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();

        assert_eq!(prepared.headers().get(CONTENT_LENGTH).unwrap(), "8");
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeBodyPublication>()
                .is_none()
        );
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unmatched_stream_only_response_keeps_ordinary_streaming() {
        let calls = Arc::new(AtomicUsize::new(0));
        assert_unmatched_streaming_selector_passes_through(
            stream_processing(Arc::clone(&calls), false),
            calls.as_ref(),
        )
        .await;
    }

    #[tokio::test]
    async fn unmatched_sse_only_response_keeps_ordinary_streaming() {
        let calls = Arc::new(AtomicUsize::new(0));
        assert_unmatched_streaming_selector_passes_through(
            sse_processing(Arc::clone(&calls)),
            calls.as_ref(),
        )
        .await;
    }

    #[tokio::test]
    async fn ineligible_streaming_response_bypasses_complete_gate() {
        let (mut downstream, _, _, _) = tracked_exact_h1_body();
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/event-stream"),
            ],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            response_processing(Arc::clone(&hook_calls)),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();

        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeResponsePublication>()
                .is_none()
        );
        drop(prepared);
    }

    async fn prepared_oversize_fail_open(
        downstream_version: HttpVersion,
        declared: bool,
    ) -> (
        Response<DownstreamResponseBody>,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
    ) {
        let (mut downstream, outcomes, _, _) = tracked_exact_h1_body();
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let headers = if declared {
            vec![
                field("content-length", b"8"),
                field("content-type", b"text/plain"),
            ]
        } else {
            vec![field("content-type", b"text/plain")]
        };
        let head =
            crate::ForwardingResponseHead::ordinary(downstream_version, 200, headers).unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            downstream_version,
            response_processing_with(
                Arc::clone(&hook_calls),
                4,
                crate::HttpResponseFailureAction::Continue,
                crate::HttpResponseFailureAction::Continue,
            ),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        (prepared, hook_calls, outcomes)
    }

    #[tokio::test]
    async fn hyper_h1_dynamic_oversize_fail_open_streams_exact_original_after_held_head() {
        let (prepared, hook_calls, outcomes) =
            prepared_oversize_fail_open(HttpVersion::Http11, false).await;
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeResponsePublication>()
                .is_some(),
            "dynamic fail-open must retain the exact head publication fence"
        );
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(1);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "fail-open delivery must wait for the exact terminal transport acknowledgement"
        );
        let mut byte = [0_u8; 1];
        tokio::time::timeout(Duration::from_secs(1), async {
            while !wire.ends_with(b"0\r\n\r\n") {
                client.read_exact(&mut byte).await.unwrap();
                wire.push(byte[0]);
            }
        })
        .await
        .unwrap();
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        drop(client);
        serving.await.unwrap().unwrap();
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        assert!(
            wire.windows(b"\r\n\r\n".len())
                .any(|part| part == b"\r\n\r\n")
        );
        assert!(wire.ends_with(b"8\r\ncomplete\r\n0\r\n\r\n"));
    }

    #[tokio::test]
    async fn hyper_h2_declared_oversize_fail_open_bypasses_without_source_acquisition() {
        let (prepared, hook_calls, _) = prepared_oversize_fail_open(HttpVersion::Http2, true).await;
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeResponsePublication>()
                .is_none(),
            "declared fail-open must use ordinary forwarding before source ownership moves"
        );
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"complete");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        drop(sender);
        connection.abort();
        serving.abort();
    }

    #[tokio::test]
    async fn hyper_h2_dynamic_oversize_fail_open_waits_for_terminal_transport_ack() {
        let (prepared, hook_calls, outcomes) =
            prepared_oversize_fail_open(HttpVersion::Http2, false).await;
        assert!(
            prepared
                .extensions()
                .get::<hyper::body::AccessRuntimeBodyPublication>()
                .is_some()
        );
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let mut client_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        client_builder
            .initial_stream_window_size(1)
            .initial_connection_window_size(1);
        let (mut sender, connection) = client_builder
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "fail-open delivery must not complete while DATA is flow-control blocked"
        );
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"complete");
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        drop(sender);
        connection.abort();
        serving.abort();
    }

    #[tokio::test]
    async fn dynamic_fail_open_source_error_is_observed_as_delivery_failed() {
        let (mut sender, source) = TestBody::channel();
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let preparation = ForwardingResponseBody::prepare(
            &source,
            forwarding_response_policy(64),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let forwarded = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::new(AtomicUsize::new(0)),
            }),
            None,
            Some(Box::new(RecordingDownstreamAbort(Arc::new(
                AtomicUsize::new(0),
            )))),
        );
        sender
            .send_data(Bytes::from_static(b"first"))
            .await
            .unwrap();
        sender.abort();

        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![field("content-type", b"text/plain")],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(forwarded),
        );
        let delivery = Arc::new(Mutex::new(Vec::new()));
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            response_processing_with_observation(
                Arc::clone(&hook_calls),
                4,
                crate::HttpResponseFailureAction::Continue,
                crate::HttpResponseFailureAction::Continue,
                Some(Box::new(FiniteDeliveryObservation(Arc::clone(&delivery)))),
            ),
            clock,
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (mut client, server) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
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
        assert!(serving.await.unwrap().is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if delivery
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_slice()
                    == [ForwardingDeliveryOutcome::DeliveryFailed]
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("source replay failure must preserve DeliveryFailed observation");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Failed).await;
    }

    #[tokio::test]
    async fn dynamic_fail_open_mid_data_transport_abort_is_delivery_failed() {
        let (mut downstream, outcomes, _, _) =
            tracked_exact_h1_body_with(Bytes::from(vec![b'x'; 128 * 1_024]));
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let head = crate::ForwardingResponseHead::ordinary(
            HttpVersion::Http2,
            200,
            vec![field("content-type", b"text/plain")],
        )
        .unwrap();
        let response = ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let delivery = Arc::new(Mutex::new(Vec::new()));
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http2,
            response_processing_with_observation(
                Arc::new(AtomicUsize::new(0)),
                4,
                crate::HttpResponseFailureAction::Continue,
                crate::HttpResponseFailureAction::Continue,
                Some(Box::new(FiniteDeliveryObservation(Arc::clone(&delivery)))),
            ),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        let response = Arc::new(Mutex::new(Some(prepared)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let mut client_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        client_builder
            .initial_stream_window_size(1_024)
            .initial_connection_window_size(1_024);
        let (mut sender, connection) = client_builder
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let connection = tokio::spawn(connection);
        let mut response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert!(!frame.into_data().unwrap().is_empty());
        drop(response);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if delivery
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_slice()
                    == [ForwardingDeliveryOutcome::DeliveryFailed]
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("an accepted partial replay DATA transport abort must be DeliveryFailed");
        drop(sender);
        connection.abort();
        serving.abort();
        wait_for_terminal_outcome(&outcomes, ForwardingTerminalOutcome::Completed).await;
    }

    #[tokio::test]
    async fn hyper_h2_headers_acceptance_crosses_and_stream_cancel_fails_delivery() {
        let starts = Arc::new(AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let first_byte = DownstreamFirstByte::new(Arc::new(move || {
            observed_starts.fetch_add(1, Ordering::SeqCst);
        }));
        let (delivery, mut delivered) = tokio::sync::oneshot::channel();
        let body_publication = DownstreamBodyPublication::new(false);
        let body = DownstreamResponseBody::streaming(
            ResponseSource::Processed(ProcessedSource {
                queued: Arc::new(Mutex::new(Some(ProcessedQueue {
                    content: Some(Bytes::from(vec![b'x'; 1024 * 1_024])),
                    trailers: Some(Vec::new()),
                    _charge: None,
                }))),
                cancelled: ForwardingCancellation::new(),
                publication: first_byte.clone(),
                delivery: Some(delivery),
                body_publication: body_publication.clone(),
            }),
            true,
            false,
            None,
            None,
            None,
        );
        let mut response = Response::new(body);
        response
            .extensions_mut()
            .insert(first_byte.hyper_response_extension());
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let mut client_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        client_builder
            .initial_stream_window_size(1_024)
            .initial_connection_window_size(1_024);
        let (mut sender, connection) = client_builder
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(TestBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut delivered)
                .await
                .is_err(),
            "h2 DATA acceptance must not report full transport delivery"
        );
        drop(response);
        drop(sender);
        connection.abort();
        serving.abort();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut delivered)
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn hyper_h2_active_small_data_reaches_peer_before_delivery_acknowledgement() {
        let starts = Arc::new(AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let first_byte = DownstreamFirstByte::new(Arc::new(move || {
            observed_starts.fetch_add(1, Ordering::SeqCst);
        }));
        let (data_complete, mut data_completed) = tokio::sync::oneshot::channel();
        let data_state = QueuedSegmentState::new(first_byte, data_complete);
        let (end_complete, end_completed) = tokio::sync::oneshot::channel();
        let end_state =
            QueuedSegmentState::new(DownstreamFirstByte::new(Arc::new(|| {})), end_complete);
        let (commands, receiver) = tokio::sync::mpsc::channel(2);
        commands
            .try_send(ActiveResponseCommand::Data {
                content: Bytes::from_static(b"body"),
                lease: QueuedSegmentLease::new(data_state),
            })
            .unwrap();
        commands
            .try_send(ActiveResponseCommand::End {
                trailers: None,
                lease: QueuedSegmentLease::new(end_state),
            })
            .unwrap();
        drop(commands);

        let body_publication = DownstreamBodyPublication::new(false);
        let body = DownstreamResponseBody::streaming(
            ResponseSource::Active(ActiveResponseSource {
                commands: receiver,
                end: None,
                completed: false,
                body_publication: body_publication.clone(),
                cancellation: ForwardingCancellation::new(),
            }),
            true,
            false,
            None,
            None,
            None,
        );
        let mut response = Response::new(body);
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(TestBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut body = response.into_body();
        let frame = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), b"body".as_slice());
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        tokio::time::timeout(Duration::from_secs(1), &mut data_completed)
            .await
            .expect("successful h2 codec flush must complete the marked DATA")
            .unwrap();
        let terminal = body.frame().await;
        if let Some(frame) = terminal {
            assert!(frame.unwrap().into_data().unwrap().is_empty());
            assert!(body.frame().await.is_none());
        }
        end_completed.await.unwrap();

        drop(body);
        drop(sender);
        connection.abort();
        serving.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn hyper_h2_large_marked_data_completes_once_after_final_fragment_flush() {
        const PEER_WINDOW: u32 = 1_024;
        const MAX_FRAME_SIZE: u32 = 16_384;
        const PAYLOAD_LEN: usize = (MAX_FRAME_SIZE as usize * 2) + 1;

        let starts = Arc::new(AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let first_byte = DownstreamFirstByte::new(Arc::new(move || {
            observed_starts.fetch_add(1, Ordering::SeqCst);
        }));
        let (data_complete, mut data_completed) = tokio::sync::oneshot::channel();
        let data_state = QueuedSegmentState::new(first_byte, data_complete);
        let (end_complete, end_completed) = tokio::sync::oneshot::channel();
        let end_state =
            QueuedSegmentState::new(DownstreamFirstByte::new(Arc::new(|| {})), end_complete);
        let expected = Bytes::from(vec![b'x'; PAYLOAD_LEN]);
        let (commands, command_receiver) = tokio::sync::mpsc::channel(2);
        commands
            .try_send(ActiveResponseCommand::Data {
                content: expected.clone(),
                lease: QueuedSegmentLease::new(data_state),
            })
            .unwrap();
        commands
            .try_send(ActiveResponseCommand::End {
                trailers: None,
                lease: QueuedSegmentLease::new(end_state),
            })
            .unwrap();
        drop(commands);

        let body_publication = DownstreamBodyPublication::new(false);
        let body = DownstreamResponseBody::streaming(
            ResponseSource::Active(ActiveResponseSource {
                commands: command_receiver,
                end: None,
                completed: false,
                body_publication: body_publication.clone(),
                cancellation: ForwardingCancellation::new(),
            }),
            true,
            false,
            None,
            None,
            None,
        );
        let mut response = Response::new(body);
        response
            .extensions_mut()
            .insert(body_publication.hyper_extension());
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let mut client_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        client_builder
            .initial_stream_window_size(PEER_WINDOW)
            .max_frame_size(MAX_FRAME_SIZE);
        let (mut sender, connection) = client_builder
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/")
                    .body(TestBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut body = response.into_body();
        let first = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(!first.is_empty());
        assert!(first.len() <= PEER_WINDOW as usize);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut data_completed)
                .await
                .is_err(),
            "the marker completed before the flow-controlled final fragment was flushed"
        );

        let mut received = first.to_vec();
        while received.len() < PAYLOAD_LEN {
            let data = tokio::time::timeout(Duration::from_secs(1), body.frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            received.extend_from_slice(&data);
        }
        assert_eq!(received, expected);
        tokio::time::timeout(Duration::from_secs(1), &mut data_completed)
            .await
            .expect("the marked DATA must complete after its final fragment flush")
            .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        let terminal = body.frame().await;
        if let Some(frame) = terminal {
            assert!(frame.unwrap().into_data().unwrap().is_empty());
            assert!(body.frame().await.is_none());
        }
        end_completed.await.unwrap();
        drop(body);
        drop(sender);
        connection.abort();
        serving.abort();
    }

    #[test]
    fn dropping_unfinished_active_response_source_cancels_the_relay() {
        let cancellation = ForwardingCancellation::new();
        let (_commands, receiver) = tokio::sync::mpsc::channel(1);
        drop(ActiveResponseSource {
            commands: receiver,
            end: None,
            completed: false,
            body_publication: DownstreamBodyPublication::new(false),
            cancellation: cancellation.clone(),
        });
        assert!(cancellation.is_cancelled());
    }

    #[tokio::test]
    async fn hyper_h1_exact_final_chunk_reaches_wire_without_cleanup_poll() {
        let (body, outcomes, aborts, abandons) = tracked_exact_h1_body();
        let mut response = Response::new(body);
        *response.status_mut() = StatusCode::OK;
        *response.version_mut() = Version::HTTP_11;
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("8"));
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move {
                Ok::<_, Infallible>(
                    response
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                        .expect("the wire test serves exactly one response"),
                )
            }
        });
        let (mut client, server) = tokio::io::duplex(4_096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut wire))
            .await
            .expect("Hyper must not wait for a post-final body poll")
            .unwrap();
        serving.await.unwrap().unwrap();

        assert!(wire.ends_with(b"\r\n\r\ncomplete"));
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn h1_drains_trailers_before_reuse() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-final", HeaderValue::from_static("yes"));
        let mut body = scripted_body(false, None, vec![Ok(None)], Ok(Some(trailers)), None, None);
        assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
        assert!(body.is_end_stream());
    }

    #[tokio::test]
    async fn h1_chunked_response_publishes_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.append("x-final", HeaderValue::from_static("one"));
        trailers.append("x-final", HeaderValue::from_static("two"));
        let response = finish_response(
            ResponseShape {
                status: StatusCode::OK,
                version: Version::HTTP_11,
                headers: HeaderMap::new(),
                suppresses_body: false,
                h1_content_length: None,
            },
            ResponseSource::Scripted(ScriptedSource {
                data: vec![Ok(None)].into(),
                trailers: Some(Ok(Some(trailers))),
            }),
            None,
            None,
        )
        .await
        .unwrap();
        let mut body = response.into_body();
        assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
        let Poll::Ready(Ok(Some(_trailers))) = Pin::new(&mut body)
            .poll_http1_ordered_trailers(&mut Context::from_waker(std::task::Waker::noop()))
        else {
            panic!("expected HTTP/1.1 chunked response trailers");
        };
    }

    #[test]
    fn product_protected_response_trailers_are_suppressed_on_h1_and_h2() {
        for h2 in [false, true] {
            let mut trailers = HeaderMap::new();
            trailers.insert("x-final", HeaderValue::from_static("public"));
            trailers.insert(
                "x-private-subject",
                HeaderValue::from_static("private-sentinel"),
            );
            trailers.append(
                "X-Product-Rejection",
                HeaderValue::from_static("content_rejected"),
            );
            trailers.append("x-product-rejection", HeaderValue::from_static("duplicate"));
            let mut body = DownstreamResponseBody::streaming(
                ResponseSource::Scripted(ScriptedSource {
                    data: vec![Ok(None)].into(),
                    trailers: Some(Ok(Some(trailers))),
                }),
                true,
                !h2,
                None,
                None,
                None,
            );
            body.set_header_policy(
                crate::HttpIngressHeaderPolicy::new(
                    vec![],
                    vec![],
                    vec![
                        http_access_types::HeaderName::new("x-private-subject").unwrap(),
                        http_access_types::HeaderName::new("x-product-rejection").unwrap(),
                    ],
                )
                .unwrap(),
            );
            assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
            let Poll::Ready(Ok(Some(lines))) = body
                .poll_source_ordered_trailers(&mut Context::from_waker(std::task::Waker::noop()))
            else {
                panic!("expected safe trailer");
            };
            assert_eq!(lines.len(), 1);
            assert!(lines[0].starts_with(b"x-final:"));
            assert!(
                !lines[0]
                    .windows(b"private-sentinel".len())
                    .any(|w| w == b"private-sentinel")
            );
        }
    }

    #[test]
    fn h2_preserves_response_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-final", HeaderValue::from_static("yes"));
        let mut body = scripted_body(true, None, vec![Ok(None)], Ok(Some(trailers)), None, None);
        assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
        let Poll::Ready(Some(Ok(frame))) =
            Pin::new(&mut body).poll_frame(&mut Context::from_waker(std::task::Waker::noop()))
        else {
            panic!("expected response trailers");
        };
        let trailers = frame
            .into_trailers()
            .unwrap_or_else(|_| panic!("expected response trailers"));
        assert_eq!(trailers["x-final"], "yes");
    }

    #[test]
    fn forwarded_failure_cancels_only_current_h2_stream() {
        let cancellation = H2StreamCancellation::test();
        let sibling = H2StreamCancellation::test();
        let mut body = scripted_body(
            true,
            None,
            vec![Err(RuntimeError::ServiceFailure)],
            Ok(None),
            Some(cancellation.clone()),
            None,
        );
        assert!(matches!(
            poll_data(&mut body),
            Poll::Ready(Some(Err(RuntimeError::ServiceFailure)))
        ));
        assert!(cancellation.is_cancelled());
        assert!(!sibling.is_cancelled());
    }

    #[test]
    fn body_chunk_buf_retains_forwarding_delivery_lifetime() {
        let lifetime = Arc::new(());
        let chunk =
            ForwardingResponseChunk::test_chunk(Bytes::from_static(b"abc"), Arc::clone(&lifetime));
        let mut wrapped = DownstreamBodyChunk::forwarded(chunk);
        assert_eq!(Arc::strong_count(&lifetime), 2);
        wrapped.advance(3);
        assert_eq!(wrapped.remaining(), 0);
        assert_eq!(Arc::strong_count(&lifetime), 2);
        drop(wrapped);
        assert_eq!(Arc::strong_count(&lifetime), 1);
    }

    #[test]
    fn opaque_owner_survives_head_and_final_chunk_until_terminal_eof() {
        let drops = Arc::new(AtomicUsize::new(0));
        let owner: OpaqueResponseOwner = Box::new(DropCounter(Arc::clone(&drops)));
        let mut body = scripted_body(
            false,
            Some(1),
            vec![Ok(Some(b"a")), Ok(None)],
            Ok(None),
            None,
            Some(owner),
        );
        assert!(matches!(poll_data(&mut body), Poll::Ready(Some(Ok(_)))));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn opaque_owner_drops_with_abandoned_body() {
        let drops = Arc::new(AtomicUsize::new(0));
        let owner: OpaqueResponseOwner = Box::new(DropCounter(Arc::clone(&drops)));
        let body = scripted_body(
            false,
            None,
            vec![Ok(Some(b"a"))],
            Ok(None),
            None,
            Some(owner),
        );
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn body_owner_survives_terminal_eof_until_hyper_drops_body() {
        let drops = Arc::new(AtomicUsize::new(0));
        let owner: OpaqueResponseOwner = Box::new(DropCounter(Arc::clone(&drops)));
        let mut body = scripted_body(false, None, vec![Ok(None)], Ok(None), None, None);
        body.retain_body_owner(owner);

        assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn opaque_owner_survives_h2_data_eof_until_trailer_completion() {
        let drops = Arc::new(AtomicUsize::new(0));
        let owner: OpaqueResponseOwner = Box::new(DropCounter(Arc::clone(&drops)));
        let mut trailers = HeaderMap::new();
        trailers.insert("x-final", HeaderValue::from_static("yes"));
        let mut body = scripted_body(
            true,
            None,
            vec![Ok(None)],
            Ok(Some(trailers)),
            None,
            Some(owner),
        );
        assert!(matches!(poll_data(&mut body), Poll::Ready(None)));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Ready(Some(Ok(_)))
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn suppression_and_content_length_matrix_matches_downstream_contract() {
        let cases = [
            ("HEAD", 200, Some("7"), true, Some("7")),
            ("GET", 204, Some("7"), true, None),
            ("GET", 205, Some("7"), true, Some("0")),
            ("GET", 304, Some("7"), true, Some("7")),
            ("GET", 200, Some("0"), false, Some("0")),
        ];
        for (request_method, status, length, suppressed, expected_length) in cases {
            let fields = length
                .map(|length| vec![field("content-length", length.as_bytes())])
                .unwrap_or_default();
            let shape = response_shape(
                status,
                &fields,
                &method(request_method),
                HttpVersion::Http11,
            )
            .unwrap();
            assert_eq!(shape.suppresses_body, suppressed);
            assert_eq!(
                shape
                    .headers
                    .get(CONTENT_LENGTH)
                    .map(|value| value.to_str().unwrap()),
                expected_length
            );
        }
    }

    #[test]
    fn h2_rejects_noncanonical_content_length_shapes_without_h1_pacing() {
        for fields in [
            vec![field("content-length", b"5"), field("content-length", b"5")],
            vec![field("content-length", b"5, 5")],
            vec![field("content-length", b"01")],
            vec![field("content-length", b"+1")],
        ] {
            assert!(matches!(
                response_shape(200, &fields, &method("GET"), HttpVersion::Http2),
                Err(RuntimeError::InvalidInput)
            ));
        }

        let shape = response_shape(
            200,
            &[field("content-length", b"5")],
            &method("GET"),
            HttpVersion::Http2,
        )
        .unwrap();
        assert_eq!(shape.headers[CONTENT_LENGTH], "5");
        assert_eq!(shape.h1_content_length, None);
    }

    #[test]
    fn status_suppression_does_not_skip_content_length_validation() {
        for version in [HttpVersion::Http11, HttpVersion::Http2] {
            for status in [204, 205] {
                for fields in [
                    vec![field("content-length", b"5"), field("content-length", b"5")],
                    vec![field("content-length", b"5, 5")],
                    vec![field("content-length", b"01")],
                    vec![field("content-length", b"+1")],
                ] {
                    assert!(matches!(
                        response_shape(status, &fields, &method("GET"), version),
                        Err(RuntimeError::InvalidInput)
                    ));
                }
            }
        }
    }

    #[test]
    fn h1_head_and_not_modified_retain_representation_content_length() {
        for (method, status) in [("HEAD", 200), ("GET", 304)] {
            let shape = response_shape(
                status,
                &[field("content-length", b"7")],
                &self::method(method),
                HttpVersion::Http11,
            )
            .unwrap();
            assert!(shape.suppresses_body);
            assert_eq!(shape.headers[CONTENT_LENGTH], "7");
            assert_eq!(shape.h1_content_length, Some(7));
        }
    }

    #[tokio::test]
    async fn suppressed_and_exact_empty_responses_retain_owner_until_head_body_drop() {
        for (request_method, content_length, data) in [
            ("HEAD", None, Some(Bytes::from_static(b"suppressed"))),
            ("GET", Some("0"), None),
        ] {
            let drops = Arc::new(AtomicUsize::new(0));
            let owner: OpaqueResponseOwner = Box::new(DropCounter(Arc::clone(&drops)));
            let fields = content_length
                .map(|length| vec![field("content-length", length.as_bytes())])
                .unwrap_or_default();
            let shape =
                response_shape(200, &fields, &method(request_method), HttpVersion::Http11).unwrap();
            let response = finish_response(
                shape,
                ResponseSource::Scripted(ScriptedSource {
                    data: vec![Ok(data), Ok(None)].into(),
                    trailers: Some(Ok(None)),
                }),
                Some(owner),
                None,
            )
            .await
            .unwrap();

            assert!(response.body().is_end_stream());
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            drop(response);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn local_runtime_response_streams_through_the_private_adapter() {
        let bounds = BodyBounds::new(64, 64, 32, 0, 0, 100).unwrap();
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let body = RuntimeBody::from_chunks(
            vec![b"local-body".to_vec()],
            bounds,
            clock,
            crate::test_body_budget(1_024).unwrap(),
            100,
        )
        .unwrap();
        let response = RuntimeResponse::new(
            200,
            Vec::new(),
            body,
            LocalResponsePolicy {
                body_bounds: bounds,
                max_header_count: 8,
                max_header_bytes: 1_024,
                request_brand: Arc::new(()),
            },
        )
        .unwrap();
        let mut response = local_response(response, &method("GET"), HttpVersion::Http11)
            .await
            .unwrap();
        let Poll::Ready(Some(Ok(chunk))) = poll_data(response.body_mut()) else {
            panic!("expected local response data");
        };
        assert_eq!(chunk.chunk(), b"local-body");
        assert!(matches!(poll_data(response.body_mut()), Poll::Ready(None)));
    }

    #[tokio::test]
    async fn local_runtime_final_owner_survives_until_terminal_trailer_completion() {
        let drops = Arc::new(AtomicUsize::new(0));
        let bounds = BodyBounds::new(64, 64, 32, 0, 0, 100).unwrap();
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let body = RuntimeBody::from_chunks(
            vec![b"local-body".to_vec()],
            bounds,
            clock,
            crate::test_body_budget(1_024).unwrap(),
            100,
        )
        .unwrap();
        let response = RuntimeResponse::new(
            200,
            Vec::new(),
            body,
            LocalResponsePolicy {
                body_bounds: bounds,
                max_header_count: 8,
                max_header_bytes: 1_024,
                request_brand: Arc::new(()),
            },
        )
        .unwrap()
        .with_final_owner(DropCounter(Arc::clone(&drops)));

        let mut response = local_response(response, &method("GET"), HttpVersion::Http11)
            .await
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        let Poll::Ready(Some(Ok(chunk))) = poll_data(response.body_mut()) else {
            panic!("expected local response data");
        };
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(chunk);
        assert!(matches!(poll_data(response.body_mut()), Poll::Ready(None)));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(matches!(
            Pin::new(response.body_mut())
                .poll_http1_ordered_trailers(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn local_runtime_final_owner_releases_when_downstream_abandons_body() {
        let drops = Arc::new(AtomicUsize::new(0));
        let bounds = BodyBounds::new(64, 64, 32, 0, 0, 100).unwrap();
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
        let body = RuntimeBody::from_chunks(
            vec![b"local-body".to_vec()],
            bounds,
            clock,
            crate::test_body_budget(1_024).unwrap(),
            100,
        )
        .unwrap();
        let response = RuntimeResponse::new(
            200,
            Vec::new(),
            body,
            LocalResponsePolicy {
                body_bounds: bounds,
                max_header_count: 8,
                max_header_bytes: 1_024,
                request_brand: Arc::new(()),
            },
        )
        .unwrap()
        .with_final_owner(DropCounter(Arc::clone(&drops)));

        let response = local_response(response, &method("GET"), HttpVersion::Http11)
            .await
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(response);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    struct PassiveTestAdmission(bool);

    impl crate::PassiveObservationAdmission for PassiveTestAdmission {
        fn try_acquire_slot(&self) -> Option<Box<dyn Send>> {
            self.0.then(|| Box::new(()) as Box<dyn Send>)
        }

        fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
            Arc::new(crate::TestBodyStorageAccounting)
        }
    }

    #[derive(Default)]
    struct PassiveRecords {
        payloads: Vec<Vec<u8>>,
        terminal: Option<(crate::ObservationIntegrity, u64)>,
        terminal_count: usize,
        sse_source_outcome: Option<crate::SseResponseSourceOutcome>,
        stream_source_outcome: Option<crate::ForwardingSourceOutcome>,
        sse_delivery_outcome: Option<crate::SseResponseDeliveryOutcome>,
        stream_delivery_outcome: Option<crate::StreamResponseDeliveryOutcome>,
    }

    struct PassiveSseObserver(Arc<Mutex<PassiveRecords>>);

    impl crate::SseResponseObservation for PassiveSseObserver {
        fn try_source_event(&mut self, event: crate::SseResponseEvent<'_>) -> ObservationDelivery {
            self.0
                .lock()
                .unwrap()
                .payloads
                .push(event.data().as_bytes().to_vec());
            ObservationDelivery::Accepted
        }
        fn effective_mode(&self) -> Option<crate::SseResponseEffectiveMode> {
            None
        }
        fn try_effective_event(
            &mut self,
            _event: crate::SseResponseEffectiveEvent<'_>,
        ) -> (
            ObservationDelivery,
            Option<Box<dyn crate::PublicationFence>>,
        ) {
            (ObservationDelivery::Accepted, None)
        }
        fn view_complete(&mut self, _completion: crate::SseResponseViewCompletion) {}
        fn source_complete(&mut self, completion: crate::SseResponseSourceCompletion) {
            let mut records = self.0.lock().unwrap();
            records.terminal_count += 1;
            records.terminal = Some((completion.integrity(), completion.dropped_count()));
            records.sse_source_outcome = Some(completion.outcome());
        }
        fn delivery_complete(&mut self, completion: crate::SseResponseDeliveryCompletion) {
            self.0.lock().unwrap().sse_delivery_outcome = Some(completion.outcome());
        }
    }

    struct PassiveStreamObserver(Arc<Mutex<PassiveRecords>>);

    impl crate::StreamResponseObservation for PassiveStreamObserver {
        fn try_source_message(
            &mut self,
            message: crate::StreamResponseMessage<'_>,
        ) -> ObservationDelivery {
            self.0
                .lock()
                .unwrap()
                .payloads
                .push(message.payload().to_vec());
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
            let mut records = self.0.lock().unwrap();
            records.terminal_count += 1;
            records.terminal = Some((completion.integrity(), completion.dropped_count()));
            records.stream_source_outcome = Some(completion.outcome());
        }
        fn delivery_complete(&mut self, completion: crate::StreamResponseDeliveryCompletion) {
            self.0.lock().unwrap().stream_delivery_outcome = Some(completion.outcome());
        }
    }

    async fn collect_passive_body(response: &mut Response<DownstreamResponseBody>) -> Vec<u8> {
        let mut output = Vec::new();
        while let Some(result) =
            poll_fn(|context| Pin::new(response.body_mut()).poll_data_chunk(context)).await
        {
            let mut chunk = result.unwrap();
            output.extend_from_slice(chunk.chunk());
            chunk.advance(chunk.remaining());
        }
        let _ = poll_fn(|context| {
            hyper::body::Http1OrderedBody::poll_http1_ordered_trailers(
                Pin::new(response.body_mut()),
                context,
            )
        })
        .await
        .unwrap();
        output
    }

    async fn wait_for_passive_terminal(records: &Arc<Mutex<PassiveRecords>>) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while records.lock().unwrap().terminal.is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    fn selection_test_response(source: Bytes, headers: Vec<HeaderField>) -> ForwardingResponse {
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source);
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, headers).unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        )
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn active_sse_setup_failure_preserves_independent_observer_ownership() {
        use std::io::Write;
        for gzip in [false, true] {
            for action in [
                crate::SseResponseFailureAction::Continue,
                crate::SseResponseFailureAction::Deny,
                crate::SseResponseFailureAction::Error,
            ] {
                let mut headers = vec![field("content-type", b"text/event-stream")];
                let plain = b"data: usage

";
                let source = if gzip {
                    headers.push(field("content-encoding", b"gzip"));
                    let mut encoder =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    encoder.write_all(plain).unwrap();
                    Bytes::from(encoder.finish().unwrap())
                } else {
                    Bytes::from_static(plain)
                };
                let response = selection_test_response(source.clone(), headers);
                let records = Arc::new(Mutex::new(PassiveRecords::default()));
                let active_records = Arc::new(Mutex::new(PassiveRecords::default()));
                let limits = crate::SseResponseLimits::new(1024, 1024, 4096).unwrap();
                let independent = crate::SseResponseObservationProcessing::new(
                    limits,
                    Arc::new(PassiveTestAdmission(true)),
                    Box::new(PassiveSseObserver(Arc::clone(&records))),
                );
                let capacity = match action {
                    crate::SseResponseFailureAction::Continue => crate::CapacityAction::Continue,
                    crate::SseResponseFailureAction::Deny
                    | crate::SseResponseFailureAction::Error => crate::CapacityAction::Error,
                };
                let binding = crate::SseResponseBinding::new(
                    crate::SseResponseBindingInput {
                        on_capacity: capacity,
                        max_replacement_bytes: Some(2048),
                        decision_budget: Duration::from_secs(1),
                        on_failure: action,
                    },
                    limits,
                )
                .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let admission = crate::SseResponseAdmission::new(1, 65536).unwrap();
                let mut occupied = crate::SseResponseProcessing::new(
                    limits,
                    crate::SseResponseBinding::new(
                        crate::SseResponseBindingInput {
                            on_capacity: capacity,
                            max_replacement_bytes: Some(2048),
                            decision_budget: Duration::from_secs(1),
                            on_failure: action,
                        },
                        limits,
                    )
                    .unwrap(),
                    Arc::new(RetainSseHook(Arc::clone(&calls))),
                    admission.clone(),
                    None,
                )
                .into_parts(ForwardingCancellation::new(), response.source_attempt_id());
                if !gzip {
                    occupied.relay.try_admit().unwrap();
                }
                let active = crate::SseResponseProcessing::new(
                    limits,
                    binding,
                    Arc::new(RetainSseHook(Arc::clone(&calls))),
                    admission,
                    Some(Box::new(PassiveSseObserver(Arc::clone(&active_records)))),
                );
                let processing = crate::ForwardingResponseProcessing::new(
                    None,
                    Some(active),
                    None,
                    None,
                    Some(independent),
                )
                .unwrap();
                let result = processed_forwarded_response(
                    response,
                    Box::new(()),
                    &method("GET"),
                    HttpVersion::Http11,
                    processing,
                    Arc::new(TestClock(AtomicU64::new(0))),
                    ForwardingCancellation::new(),
                )
                .await;
                if action == crate::SseResponseFailureAction::Continue {
                    let mut response = result.unwrap();
                    assert_eq!(collect_passive_body(&mut response).await, source);
                    wait_for_passive_terminal(&records).await;
                    let records = records.lock().unwrap();
                    assert_eq!(records.payloads, [b"usage".to_vec()]);
                    assert_eq!(
                        records.sse_source_outcome,
                        Some(crate::SseResponseSourceOutcome::Complete)
                    );
                    assert_eq!(
                        records.terminal,
                        Some((crate::ObservationIntegrity::Complete, 0))
                    );
                } else {
                    assert!(result.is_err());
                    let records = records.lock().unwrap();
                    assert_eq!(records.payloads, [] as [Vec<u8>; 0]);
                    assert_eq!(
                        records.sse_source_outcome,
                        Some(crate::SseResponseSourceOutcome::PolicyCancelled)
                    );
                    assert_eq!(
                        records.terminal,
                        Some((crate::ObservationIntegrity::Complete, 0))
                    );
                }
                assert_eq!(records.lock().unwrap().terminal_count, 1);
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                let active_records = active_records.lock().unwrap();
                assert_eq!(active_records.terminal_count, 1);
                assert_eq!(active_records.payloads, [] as [Vec<u8>; 0]);
                assert_eq!(
                    active_records.terminal,
                    Some((crate::ObservationIntegrity::Complete, 0))
                );
                assert_eq!(
                    active_records.sse_source_outcome,
                    Some(crate::SseResponseSourceOutcome::PolicyCancelled)
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn active_connect_setup_failure_preserves_independent_observer_ownership() {
        for invalid_framing in [false, true] {
            for action in [
                crate::StreamResponseFailureAction::Continue,
                crate::StreamResponseFailureAction::Deny,
                crate::StreamResponseFailureAction::Error,
            ] {
                let mut headers = vec![field("content-type", b"application/connect+json")];
                if invalid_framing {
                    headers.push(field("connect-content-encoding", b"br"));
                }
                let source = Bytes::from_static(b"\0\0\0\0\x03one\x02\0\0\0\x02{}");
                let response = selection_test_response(source.clone(), headers);
                let records = Arc::new(Mutex::new(PassiveRecords::default()));
                let active_records = Arc::new(Mutex::new(PassiveRecords::default()));
                let limits = crate::StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
                let independent = crate::StreamResponseObservationProcessing::new(
                    crate::StreamFramingProfile::Connect,
                    limits,
                    Arc::new(PassiveTestAdmission(true)),
                    Box::new(PassiveStreamObserver(Arc::clone(&records))),
                );
                let capacity = match action {
                    crate::StreamResponseFailureAction::Continue => crate::CapacityAction::Continue,
                    crate::StreamResponseFailureAction::Deny
                    | crate::StreamResponseFailureAction::Error => crate::CapacityAction::Error,
                };
                let binding = crate::StreamResponseBinding::new(
                    crate::StreamResponseBindingInput {
                        on_capacity: capacity,
                        max_replacement_bytes: Some(2048),
                        decision_budget: Duration::from_secs(1),
                        on_failure: action,
                    },
                    limits,
                )
                .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let admission = crate::StreamResponseAdmission::new(1, 65536).unwrap();
                let mut occupied = crate::StreamResponseProcessing::new(
                    crate::StreamFramingProfile::Connect,
                    limits,
                    crate::StreamResponseBinding::new(
                        crate::StreamResponseBindingInput {
                            on_capacity: capacity,
                            max_replacement_bytes: Some(2048),
                            decision_budget: Duration::from_secs(1),
                            on_failure: action,
                        },
                        limits,
                    )
                    .unwrap(),
                    Arc::new(StreamDecisionHook {
                        calls: Arc::clone(&calls),
                        deny: false,
                    }),
                    admission.clone(),
                    None,
                )
                .into_parts(
                    &[],
                    ForwardingCancellation::new(),
                    response.source_attempt_id(),
                )
                .unwrap();
                if !invalid_framing {
                    occupied.relay.try_admit().unwrap();
                }
                let active = crate::StreamResponseProcessing::new(
                    crate::StreamFramingProfile::Connect,
                    limits,
                    binding,
                    Arc::new(StreamDecisionHook {
                        calls: Arc::clone(&calls),
                        deny: false,
                    }),
                    admission,
                    Some(Box::new(PassiveStreamObserver(Arc::clone(&active_records)))),
                );
                let processing = crate::ForwardingResponseProcessing::new(
                    Some(active),
                    None,
                    None,
                    Some(independent),
                    None,
                )
                .unwrap();
                let result = processed_forwarded_response(
                    response,
                    Box::new(()),
                    &method("GET"),
                    HttpVersion::Http11,
                    processing,
                    Arc::new(TestClock(AtomicU64::new(0))),
                    ForwardingCancellation::new(),
                )
                .await;
                if action == crate::StreamResponseFailureAction::Continue {
                    let mut response = result.unwrap();
                    assert_eq!(collect_passive_body(&mut response).await, source);
                    wait_for_passive_terminal(&records).await;
                    let records = records.lock().unwrap();
                    if invalid_framing {
                        assert_eq!(records.payloads, [] as [Vec<u8>; 0]);
                        assert_eq!(
                            records.terminal.unwrap().0,
                            crate::ObservationIntegrity::Gap
                        );
                    } else {
                        assert_eq!(records.payloads, [b"one".to_vec(), b"{}".to_vec()]);
                        assert_eq!(
                            records.terminal,
                            Some((crate::ObservationIntegrity::Complete, 0))
                        );
                    }
                } else {
                    assert!(result.is_err());
                    let records = records.lock().unwrap();
                    assert_eq!(records.payloads, [] as [Vec<u8>; 0]);
                    assert_eq!(
                        records.stream_source_outcome,
                        Some(crate::ForwardingSourceOutcome::PolicyCancelled)
                    );
                    assert_eq!(
                        records.terminal,
                        Some((crate::ObservationIntegrity::Complete, 0))
                    );
                }
                assert_eq!(records.lock().unwrap().terminal_count, 1);
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                let active_records = active_records.lock().unwrap();
                assert_eq!(active_records.terminal_count, 1);
                assert_eq!(active_records.payloads, [] as [Vec<u8>; 0]);
                assert_eq!(
                    active_records.terminal,
                    Some((crate::ObservationIntegrity::Complete, 0))
                );
                assert_eq!(
                    active_records.stream_source_outcome,
                    Some(crate::ForwardingSourceOutcome::PolicyCancelled)
                );
            }
        }
    }

    #[test]
    fn admitted_response_relays_close_observation_when_shutdown_before_first_poll() {
        for sse in [true, false] {
            let records = Arc::new(Mutex::new(PassiveRecords::default()));
            let calls = Arc::new(AtomicUsize::new(0));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (source, content_type, mut processing) = if sse {
                    (
                        Bytes::from_static(b"data: never-polled\n\n"),
                        b"text/event-stream".as_slice(),
                        sse_processing(Arc::clone(&calls)),
                    )
                } else {
                    (
                        Bytes::from_static(b"\0\0\0\0\x01x"),
                        b"application/grpc".as_slice(),
                        stream_processing(Arc::clone(&calls), false),
                    )
                };
                if sse {
                    processing.sse_observation =
                        Some(crate::SseResponseObservationProcessing::new(
                            crate::SseResponseLimits::new(1024, 1024, 4096).unwrap(),
                            Arc::new(PassiveTestAdmission(true)),
                            Box::new(PassiveSseObserver(Arc::clone(&records))),
                        ));
                } else {
                    processing.stream_observation =
                        Some(crate::StreamResponseObservationProcessing::new(
                            crate::StreamFramingProfile::Grpc,
                            crate::StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
                            Arc::new(PassiveTestAdmission(true)),
                            Box::new(PassiveStreamObserver(Arc::clone(&records))),
                        ));
                }
                let prepared = processed_forwarded_response(
                    selection_test_response(source, vec![field("content-type", content_type)]),
                    Box::new(()),
                    &method("GET"),
                    HttpVersion::Http11,
                    processing,
                    Arc::new(TestClock(AtomicU64::new(0))),
                    ForwardingCancellation::new(),
                )
                .await
                .unwrap();
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert_eq!(records.lock().unwrap().terminal_count, 0);
                drop(prepared);
                // Neither spawning nor dropping the downstream response polls
                // the admitted relay on this current-thread executor.
                assert_eq!(records.lock().unwrap().terminal_count, 0);
            });
            drop(runtime);
            let records = records.lock().unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_eq!(records.payloads, [] as [Vec<u8>; 0]);
            assert_eq!(records.terminal_count, 1);
            assert_eq!(
                records.terminal,
                Some((crate::ObservationIntegrity::Complete, 0))
            );
            if sse {
                assert_eq!(
                    records.sse_source_outcome,
                    Some(crate::SseResponseSourceOutcome::PolicyCancelled)
                );
            } else {
                assert_eq!(
                    records.stream_source_outcome,
                    Some(crate::ForwardingSourceOutcome::PolicyCancelled)
                );
            }
        }
    }

    #[tokio::test]
    async fn passive_sse_malformed_after_a_unit_forwards_exact_bytes_and_gaps() {
        let source = Bytes::from_static(b"data: first\n\ndata: \xff\n\n");
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"text/event-stream")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::SseResponseObservationProcessing::new(
            crate::SseResponseLimits::new(1024, 128, 512).unwrap(),
            Arc::new(PassiveTestAdmission(true)),
            Box::new(PassiveSseObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, None, Some(observation))
                .unwrap();
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(collect_passive_body(&mut prepared).await, source);
        wait_for_passive_terminal(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.payloads, [b"first".to_vec()]);
        let terminal = records.terminal.unwrap();
        assert_eq!(terminal.0, crate::ObservationIntegrity::Gap);
        assert!(terminal.1 > 0);
    }

    #[tokio::test]
    async fn passive_sse_admission_saturation_forwards_exact_bytes_and_gaps() {
        let source = Bytes::from_static(b"data: still-forwarded\n\n");
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"text/event-stream")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::SseResponseObservationProcessing::new(
            crate::SseResponseLimits::new(1024, 128, 512).unwrap(),
            Arc::new(PassiveTestAdmission(false)),
            Box::new(PassiveSseObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, None, Some(observation))
                .unwrap();
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(collect_passive_body(&mut prepared).await, source);
        wait_for_passive_terminal(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.payloads, [] as [Vec<u8>; 0]);
        let terminal = records.terminal.unwrap();
        assert_eq!(terminal.0, crate::ObservationIntegrity::Gap);
        assert!(terminal.1 > 0);
    }

    #[tokio::test]
    async fn passive_sse_exact_h1_length_publishes_end_before_final_data_ack() {
        let source = Bytes::from_static(b"data: first\n\ndata: second\n\n");
        let content_length = source.len().to_string();
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-type", b"text/event-stream"),
                    field("content-length", content_length.as_bytes()),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::SseResponseObservationProcessing::new(
            crate::SseResponseLimits::new(1024, 128, 512).unwrap(),
            Arc::new(PassiveTestAdmission(true)),
            Box::new(PassiveSseObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, None, Some(observation))
                .unwrap();
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), collect_passive_body(&mut prepared))
                .await
                .expect("exact-length passive SSE response must not wait for its final DATA ack"),
            source
        );
        wait_for_passive_terminal(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.payloads, [b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(
            records.sse_source_outcome,
            Some(crate::SseResponseSourceOutcome::Complete)
        );
    }

    #[tokio::test]
    async fn passive_sse_downstream_abandon_does_not_claim_source_complete() {
        let source = Bytes::from_static(b"data: not-consumed\n\n");
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source);
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"text/event-stream")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::SseResponseObservationProcessing::new(
            crate::SseResponseLimits::new(1024, 128, 512).unwrap(),
            Arc::new(PassiveTestAdmission(true)),
            Box::new(PassiveSseObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, None, Some(observation))
                .unwrap();
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        drop(prepared);
        wait_for_passive_terminal(&records).await;
        assert_eq!(
            records.lock().unwrap().sse_source_outcome,
            Some(crate::SseResponseSourceOutcome::PolicyCancelled)
        );
    }

    #[tokio::test]
    async fn passive_grpc_oversize_after_a_unit_forwards_exact_bytes_and_gaps() {
        let mut wire = b"\0\0\0\0\x03one".to_vec();
        wire.extend_from_slice(b"\0\0\0\0\x20still-forwarded");
        let source = Bytes::from(wire);
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"application/grpc")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::StreamResponseObservationProcessing::new(
            crate::StreamFramingProfile::Grpc,
            crate::StreamResponseLimits::new(1024, 8, 8, 8, 256).unwrap(),
            Arc::new(PassiveTestAdmission(true)),
            Box::new(PassiveStreamObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, Some(observation), None)
                .unwrap();
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(collect_passive_body(&mut prepared).await, source);
        wait_for_passive_terminal(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.payloads, [b"one".to_vec()]);
        let terminal = records.terminal.unwrap();
        assert_eq!(terminal.0, crate::ObservationIntegrity::Gap);
        assert!(terminal.1 > 0);
    }

    #[tokio::test]
    async fn passive_grpc_exact_h1_length_publishes_end_before_final_data_ack() {
        let source = Bytes::from_static(b"\0\0\0\0\x03one\0\0\0\0\x03two");
        let content_length = source.len().to_string();
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source.clone());
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-type", b"application/grpc"),
                    field("content-length", content_length.as_bytes()),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::StreamResponseObservationProcessing::new(
            crate::StreamFramingProfile::Grpc,
            crate::StreamResponseLimits::new(1024, 8, 8, 8, 256).unwrap(),
            Arc::new(PassiveTestAdmission(true)),
            Box::new(PassiveStreamObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, Some(observation), None)
                .unwrap();
        let mut prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), collect_passive_body(&mut prepared))
                .await
                .expect("exact-length passive typed response must not wait for its final DATA ack"),
            source
        );
        wait_for_passive_terminal(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.payloads, [b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(
            records.stream_source_outcome,
            Some(crate::ForwardingSourceOutcome::Complete)
        );
    }

    #[tokio::test]
    async fn passive_grpc_downstream_abandon_does_not_claim_source_complete() {
        let source = Bytes::from_static(b"\0\0\0\0\x03one");
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(source);
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("tracked response must wrap a forwarding body");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("content-type", b"application/grpc")],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let observation = crate::StreamResponseObservationProcessing::new(
            crate::StreamFramingProfile::Grpc,
            crate::StreamResponseLimits::new(1024, 8, 8, 8, 256).unwrap(),
            Arc::new(PassiveTestAdmission(true)),
            Box::new(PassiveStreamObserver(Arc::clone(&records))),
        );
        let processing =
            crate::ForwardingResponseProcessing::new(None, None, None, Some(observation), None)
                .unwrap();
        let prepared = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            processing,
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        drop(prepared);
        wait_for_passive_terminal(&records).await;
        assert_eq!(
            records.lock().unwrap().stream_source_outcome,
            Some(crate::ForwardingSourceOutcome::PolicyCancelled)
        );
    }
}
