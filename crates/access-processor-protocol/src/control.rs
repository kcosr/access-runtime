//! Cancellation, shutdown, and protocol-error control messages.

use serde::{Deserialize, Serialize};

use crate::codec::Message;
use crate::{PROCESSING_PROTOCOL_VERSION, ProtocolError, bounds};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum CancelTag {
    #[serde(rename = "cancel")]
    Cancel,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum ShutdownTag {
    #[serde(rename = "shutdown")]
    Shutdown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum ShutdownAckTag {
    #[serde(rename = "shutdown_ack")]
    ShutdownAck,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum ProtocolErrorTag {
    #[serde(rename = "protocol_error")]
    ProtocolError,
}

/// Registered cancellation reasons.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    /// The downstream caller went away.
    CallerCancelled,
    /// The chain or step deadline expired.
    Deadline,
    /// An earlier or later terminal result made the work unnecessary.
    ChainTerminated,
    /// The selected policy generation retired.
    GenerationRetired,
    /// Shutdown exhausted its drain budget.
    Shutdown,
}

impl CancelReason {
    /// Every reason in registry order.
    pub const ALL: [Self; 5] = [
        Self::CallerCancelled,
        Self::Deadline,
        Self::ChainTerminated,
        Self::GenerationRetired,
        Self::Shutdown,
    ];
}

/// Cancellation of one pending invocation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cancel {
    #[serde(rename = "type")]
    tag: CancelTag,
    /// Negotiated semantic version.
    pub processing_protocol_version: u16,
    /// Registered reason.
    pub reason_code: CancelReason,
}

impl Cancel {
    /// Builds a cancellation.
    #[must_use]
    pub const fn new(reason_code: CancelReason) -> Self {
        Self {
            tag: CancelTag::Cancel,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            reason_code,
        }
    }
}

impl Message for Cancel {
    const TYPE: &'static str = "cancel";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        Ok(())
    }
}

/// Shutdown mode.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownMode {
    /// Finish pending work within the budget.
    Drain,
    /// Cancel pending work immediately.
    Cancel,
}

/// Session shutdown request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Shutdown {
    #[serde(rename = "type")]
    tag: ShutdownTag,
    /// Negotiated semantic version.
    pub processing_protocol_version: u16,
    /// Shutdown mode.
    pub mode: ShutdownMode,
    /// Positive remaining budget in milliseconds.
    pub remaining_budget_ms: u64,
    /// Bounded registered reason.
    pub reason: String,
}

impl Shutdown {
    /// Builds a shutdown request.
    #[must_use]
    pub fn new(mode: ShutdownMode, remaining_budget_ms: u64, reason: impl Into<String>) -> Self {
        Self {
            tag: ShutdownTag::Shutdown,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            mode,
            remaining_budget_ms,
            reason: reason.into(),
        }
    }
}

impl Message for Shutdown {
    const TYPE: &'static str = "shutdown";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        bounds::check_positive_safe_integer(self.remaining_budget_ms)?;
        bounds::check_code(&self.reason)
    }
}

/// Bounded operation or finalization counts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationCounts {
    /// Completed items.
    pub completed: u64,
    /// Cancelled items.
    pub cancelled: u64,
    /// Items still pending at acknowledgement.
    pub pending: u64,
}

impl OperationCounts {
    fn validate(self) -> Result<(), ProtocolError> {
        bounds::check_safe_integer(self.completed)?;
        bounds::check_safe_integer(self.cancelled)?;
        bounds::check_safe_integer(self.pending)
    }
}

/// Shutdown acknowledgement with counts only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownAck {
    #[serde(rename = "type")]
    tag: ShutdownAckTag,
    /// Negotiated semantic version.
    pub processing_protocol_version: u16,
    /// Invocation counts.
    pub operations: OperationCounts,
    /// Finalization attempt counts.
    pub finalizations: OperationCounts,
}

impl ShutdownAck {
    /// Builds an acknowledgement.
    #[must_use]
    pub const fn new(operations: OperationCounts, finalizations: OperationCounts) -> Self {
        Self {
            tag: ShutdownAckTag::ShutdownAck,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            operations,
            finalizations,
        }
    }
}

impl Message for ShutdownAck {
    const TYPE: &'static str = "shutdown_ack";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        self.operations.validate()?;
        self.finalizations.validate()
    }
}

/// Registered sanitized protocol-error codes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolErrorCode {
    /// Metadata failed strict decoding.
    InvalidMetadata,
    /// The semantic version is unsupported.
    UnsupportedVersion,
    /// Attachment descriptors or the raw region were invalid.
    InvalidAttachment,
    /// A frame exceeded a negotiated bound.
    FrameTooLarge,
    /// A correlation was reused or never issued.
    InvalidCorrelation,
    /// A message named an unknown binding, operation, event, or stage.
    UnknownBinding,
    /// An effect exceeded negotiated authority.
    CapabilityElevation,
    /// A result did not match its pending invocation.
    ResultMismatch,
    /// A result named a stale revision.
    StaleRevision,
    /// A result was an illegal combination.
    InvalidResult,
    /// A finalization message was invalid.
    InvalidFinalization,
    /// The handshake was invalid.
    InvalidHandshake,
    /// Any other sanitized violation.
    Other,
}

impl ProtocolErrorCode {
    /// Every code in registry order.
    pub const ALL: [Self; 13] = [
        Self::InvalidMetadata,
        Self::UnsupportedVersion,
        Self::InvalidAttachment,
        Self::FrameTooLarge,
        Self::InvalidCorrelation,
        Self::UnknownBinding,
        Self::CapabilityElevation,
        Self::ResultMismatch,
        Self::StaleRevision,
        Self::InvalidResult,
        Self::InvalidFinalization,
        Self::InvalidHandshake,
        Self::Other,
    ];
}

impl From<ProtocolError> for ProtocolErrorCode {
    fn from(error: ProtocolError) -> Self {
        match error {
            ProtocolError::MetadataTooLarge | ProtocolError::AttachmentLimitExceeded => {
                Self::FrameTooLarge
            }
            ProtocolError::InvalidJson
            | ProtocolError::DuplicateKey
            | ProtocolError::UnknownField
            | ProtocolError::MissingField
            | ProtocolError::UnknownDiscriminant
            | ProtocolError::InvalidValue
            | ProtocolError::WrongMessageType
            | ProtocolError::InvalidIdentifier
            | ProtocolError::InvalidCode
            | ProtocolError::InvalidHeader
            | ProtocolError::InvalidCheckedValue
            | ProtocolError::LimitExceeded
            | ProtocolError::DuplicateEntry
            | ProtocolError::InvalidInvocation
            | ProtocolError::PayloadEventMismatch
            | ProtocolError::InvalidStage
            | ProtocolError::InvalidView => Self::InvalidMetadata,
            ProtocolError::UnsupportedVersion => Self::UnsupportedVersion,
            ProtocolError::InvalidLimits
            | ProtocolError::InvalidBinding
            | ProtocolError::FeatureMismatch
            | ProtocolError::InvalidNegotiation
            | ProtocolError::LimitNotCovered
            | ProtocolError::ContractMismatch => Self::InvalidHandshake,
            ProtocolError::UnknownBinding => Self::UnknownBinding,
            ProtocolError::CapabilityElevation => Self::CapabilityElevation,
            ProtocolError::InvalidAttachment | ProtocolError::AttachmentLengthMismatch => {
                Self::InvalidAttachment
            }
            ProtocolError::InvalidResult
            | ProtocolError::InvalidPrepared
            | ProtocolError::InvalidCoverage
            | ProtocolError::InvalidSynthetic
            | ProtocolError::InvalidText => Self::InvalidResult,
            ProtocolError::IdentityMismatch | ProtocolError::WrongResultClass => {
                Self::ResultMismatch
            }
            ProtocolError::StaleRevision => Self::StaleRevision,
            ProtocolError::InvalidFinalization => Self::InvalidFinalization,
            _ => Self::Other,
        }
    }
}

/// Sanitized protocol-violation report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolErrorMessage {
    #[serde(rename = "type")]
    tag: ProtocolErrorTag,
    /// Negotiated semantic version.
    pub processing_protocol_version: u16,
    /// Registered code; never echoes parser data.
    pub code: ProtocolErrorCode,
    /// Whether the session closes after this report.
    pub fatal: bool,
}

impl ProtocolErrorMessage {
    /// Builds a report.
    #[must_use]
    pub const fn new(code: ProtocolErrorCode, fatal: bool) -> Self {
        Self {
            tag: ProtocolErrorTag::ProtocolError,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            code,
            fatal,
        }
    }
}

impl Message for ProtocolErrorMessage {
    const TYPE: &'static str = "protocol_error";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        Ok(())
    }
}
