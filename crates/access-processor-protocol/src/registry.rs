//! Registered code vocabularies and metric classification.
//!
//! Wire values are bounded codes validated by grammar; unknown codes are
//! legal on the wire and map to `other` for metrics.

use crate::bounds;

/// Registered receiver-declared failure and observation rejection codes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KnownErrorCode {
    /// The screening model was unavailable.
    ScreeningModelUnavailable,
    /// The screening model was overloaded.
    ScreeningModelOverloaded,
    /// The durable section exceeded its ceiling.
    DurableTimeout,
    /// The receiver was at capacity.
    ReceiverOverloaded,
    /// The receiver's durable store was unavailable.
    StoreUnavailable,
    /// No configured adapter supports the representation or profile.
    AdapterUnsupported,
    /// Content claimed a configured format but failed validation.
    MalformedContent,
    /// The receiver could not complete within its budget.
    Deadline,
    /// The receiver was shutting down.
    ShuttingDown,
    /// An unclassified receiver failure.
    InternalError,
}

impl KnownErrorCode {
    /// Every registered code in registry order.
    pub const ALL: [Self; 10] = [
        Self::ScreeningModelUnavailable,
        Self::ScreeningModelOverloaded,
        Self::DurableTimeout,
        Self::ReceiverOverloaded,
        Self::StoreUnavailable,
        Self::AdapterUnsupported,
        Self::MalformedContent,
        Self::Deadline,
        Self::ShuttingDown,
        Self::InternalError,
    ];

    /// Returns the exact wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScreeningModelUnavailable => "screening_model_unavailable",
            Self::ScreeningModelOverloaded => "screening_model_overloaded",
            Self::DurableTimeout => "durable_timeout",
            Self::ReceiverOverloaded => "receiver_overloaded",
            Self::StoreUnavailable => "store_unavailable",
            Self::AdapterUnsupported => "adapter_unsupported",
            Self::MalformedContent => "malformed_content",
            Self::Deadline => "deadline",
            Self::ShuttingDown => "shutting_down",
            Self::InternalError => "internal_error",
        }
    }
}

/// Registered result and observation reason codes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KnownReasonCode {
    /// Sensitive fields were redacted in a replacement.
    SensitiveFieldsRedacted,
    /// Policy denied the unit.
    PolicyDenied,
    /// Quota was exceeded.
    QuotaExceeded,
    /// Content was allowed without change.
    Clean,
    /// Content was observed and accounted.
    Accounted,
    /// The observation was accepted but ignored by configuration.
    Ignored,
}

impl KnownReasonCode {
    /// Every registered code in registry order.
    pub const ALL: [Self; 6] = [
        Self::SensitiveFieldsRedacted,
        Self::PolicyDenied,
        Self::QuotaExceeded,
        Self::Clean,
        Self::Accounted,
        Self::Ignored,
    ];

    /// Returns the exact wire code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SensitiveFieldsRedacted => "sensitive_fields_redacted",
            Self::PolicyDenied => "policy_denied",
            Self::QuotaExceeded => "quota_exceeded",
            Self::Clean => "clean",
            Self::Accounted => "accounted",
            Self::Ignored => "ignored",
        }
    }
}

/// Metric classification of a wire code.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CodeClass<T> {
    /// A registered code.
    Known(T),
    /// A grammatically valid but unregistered code; metrics label it
    /// `other`.
    Other,
    /// A value outside the code grammar; never accepted on the wire.
    Invalid,
}

impl<T> CodeClass<T> {
    /// Returns the metric label for this class.
    #[must_use]
    pub const fn metric_label(&self) -> &'static str
    where
        T: Copy,
    {
        match self {
            Self::Known(_) => "known",
            Self::Other => "other",
            Self::Invalid => "invalid",
        }
    }
}

/// Classifies a failure or rejection error code.
#[must_use]
pub fn classify_error_code(code: &str) -> CodeClass<KnownErrorCode> {
    if !bounds::is_code(code) {
        return CodeClass::Invalid;
    }
    KnownErrorCode::ALL
        .iter()
        .copied()
        .find(|known| known.as_str() == code)
        .map_or(CodeClass::Other, CodeClass::Known)
}

/// Classifies a result or observation reason code.
#[must_use]
pub fn classify_reason_code(code: &str) -> CodeClass<KnownReasonCode> {
    if !bounds::is_code(code) {
        return CodeClass::Invalid;
    }
    KnownReasonCode::ALL
        .iter()
        .copied()
        .find(|known| known.as_str() == code)
        .map_or(CodeClass::Other, CodeClass::Known)
}

/// Returns the metric label of an error code: the registered code or
/// `other`.
#[must_use]
pub fn error_code_label(code: &str) -> &'static str {
    match classify_error_code(code) {
        CodeClass::Known(known) => known.as_str(),
        CodeClass::Other | CodeClass::Invalid => "other",
    }
}

/// Returns the metric label of a reason code: the registered code or
/// `other`.
#[must_use]
pub fn reason_code_label(code: &str) -> &'static str {
    match classify_reason_code(code) {
        CodeClass::Known(known) => known.as_str(),
        CodeClass::Other | CodeClass::Invalid => "other",
    }
}
