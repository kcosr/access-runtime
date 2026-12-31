//! Request-owned response-processing selection and cross-profile admission.

use crate::{
    HttpResponseProcessing, RuntimeError, SseResponseObservationProcessing, SseResponseProcessing,
    StreamResponseObservationProcessing, StreamResponseProcessing,
};

/// One request-owned response selector pinned to a forwarding exchange.
///
/// Runtime selection order is explicit Connect/gRPC, explicit SSE, finite
/// HTTP, then unchanged streaming pass-through. Each supplied attachment owns
/// independent direction-specific grants, failure policy, observations, and
/// count admission. Callers share a [`crate::PayloadBudget`] across active modes and
/// isolate passive observation behind a separate drop-only admission.
pub struct ForwardingResponseProcessing {
    pub(crate) stream: Option<StreamResponseProcessing>,
    pub(crate) sse: Option<SseResponseProcessing>,
    pub(crate) finite: Option<HttpResponseProcessing>,
    pub(crate) stream_observation: Option<StreamResponseObservationProcessing>,
    pub(crate) sse_observation: Option<SseResponseObservationProcessing>,
}

impl ForwardingResponseProcessing {
    /// Creates a checked response selector with at least one processing mode.
    ///
    /// # Errors
    ///
    /// Rejects an empty selector. Each processing mode carries its own count
    /// admission and a shared retained-payload budget.
    pub fn new(
        stream: Option<StreamResponseProcessing>,
        sse: Option<SseResponseProcessing>,
        finite: Option<HttpResponseProcessing>,
        stream_observation: Option<StreamResponseObservationProcessing>,
        sse_observation: Option<SseResponseObservationProcessing>,
    ) -> Result<Self, RuntimeError> {
        if stream.is_none()
            && sse.is_none()
            && finite.is_none()
            && stream_observation.is_none()
            && sse_observation.is_none()
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            stream,
            sse,
            finite,
            stream_observation,
            sse_observation,
        })
    }
}
