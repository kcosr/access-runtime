//! Stateful operation finalization messages.

use serde::{Deserialize, Serialize};

use crate::codec::Message;
use crate::{PROCESSING_PROTOCOL_VERSION, ProtocolError, bounds};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum FinalizeAckTag {
    #[serde(rename = "finalize_ack")]
    FinalizeAck,
}

/// Finalization action.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalizeAction {
    /// Record attempted forwarding.
    Commit,
    /// Release provisional state.
    Abort,
}

/// Forwarding outcome reported with a commit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardingOutcome {
    /// The publication fence was crossed.
    PublicationStarted,
    /// The fence was crossed and a later transfer failed.
    PartialTransferFailure,
}

/// Registered proxy-owned abort reasons.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AbortReason {
    /// A later active step denied the unit.
    LaterProcessorDenied,
    /// A later active step synthesized output.
    Synthesized,
    /// The dispatch never reached publication.
    DispatchNotPublished,
    /// The result was invalid.
    InvalidResult,
    /// Coverage was unacceptable for the binding.
    CoverageRejected,
    /// The invocation was cancelled.
    Cancelled,
    /// The deadline expired.
    Deadline,
    /// The durable section exceeded its ceiling.
    DurableTimeout,
    /// The session disconnected.
    Disconnected,
    /// No result arrived.
    NoResult,
}

impl AbortReason {
    /// Every reason in registry order.
    pub const ALL: [Self; 10] = [
        Self::LaterProcessorDenied,
        Self::Synthesized,
        Self::DispatchNotPublished,
        Self::InvalidResult,
        Self::CoverageRejected,
        Self::Cancelled,
        Self::Deadline,
        Self::DurableTimeout,
        Self::Disconnected,
        Self::NoResult,
    ];
}

/// Proxy-to-receiver finalization of one operation-keyed provisional state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Finalize {
    /// Commit attempted forwarding.
    Commit {
        /// Exactly `finalize`.
        #[serde(rename = "type")]
        tag: FinalizeTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Stable operation identifier.
        operation_id: String,
        /// Unit identifier.
        unit_id: String,
        /// Final accepted revision number.
        final_revision: u64,
        /// Final revision token.
        final_revision_token: String,
        /// Forwarding outcome.
        forwarding_outcome: ForwardingOutcome,
    },
    /// Abort provisional state.
    Abort {
        /// Exactly `finalize`.
        #[serde(rename = "type")]
        tag: FinalizeTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Stable operation identifier.
        operation_id: String,
        /// Proxy-owned reason.
        reason_code: AbortReason,
    },
}

/// The fixed `finalize` type discriminant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum FinalizeTag {
    /// Exactly `finalize`.
    #[serde(rename = "finalize")]
    Finalize,
}

impl Finalize {
    /// Builds a commit.
    #[must_use]
    pub fn commit(
        operation_id: impl Into<String>,
        unit_id: impl Into<String>,
        final_revision: u64,
        final_revision_token: impl Into<String>,
        forwarding_outcome: ForwardingOutcome,
    ) -> Self {
        Self::Commit {
            tag: FinalizeTag::Finalize,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            operation_id: operation_id.into(),
            unit_id: unit_id.into(),
            final_revision,
            final_revision_token: final_revision_token.into(),
            forwarding_outcome,
        }
    }

    /// Builds an abort.
    #[must_use]
    pub fn abort(operation_id: impl Into<String>, reason_code: AbortReason) -> Self {
        Self::Abort {
            tag: FinalizeTag::Finalize,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            operation_id: operation_id.into(),
            reason_code,
        }
    }

    /// Returns the operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        match self {
            Self::Commit { operation_id, .. } | Self::Abort { operation_id, .. } => operation_id,
        }
    }

    /// Returns the action.
    #[must_use]
    pub const fn action(&self) -> FinalizeAction {
        match self {
            Self::Commit { .. } => FinalizeAction::Commit,
            Self::Abort { .. } => FinalizeAction::Abort,
        }
    }
}

impl Message for Finalize {
    const TYPE: &'static str = "finalize";

    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Commit {
                processing_protocol_version,
                operation_id,
                unit_id,
                final_revision,
                final_revision_token,
                ..
            } => {
                if *processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
                    return Err(ProtocolError::UnsupportedVersion);
                }
                bounds::check_identifier(operation_id)?;
                bounds::check_identifier(unit_id)?;
                bounds::check_safe_integer(*final_revision)?;
                if !bounds::is_revision_token(final_revision_token) {
                    return Err(ProtocolError::InvalidFinalization);
                }
                Ok(())
            }
            Self::Abort {
                processing_protocol_version,
                operation_id,
                ..
            } => {
                if *processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
                    return Err(ProtocolError::UnsupportedVersion);
                }
                bounds::check_identifier(operation_id)
            }
        }
    }
}

/// Receiver finalization state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalizeState {
    /// Committed by this attempt.
    Committed,
    /// Aborted by this attempt.
    Aborted,
    /// Already committed by an earlier attempt.
    AlreadyCommitted,
    /// Already aborted by an earlier attempt.
    AlreadyAborted,
    /// Completed work provably created no provisional state.
    NotPrepared,
    /// Receiver-owned expiry already resolved the operation.
    Expired,
    /// The receiver does not recognize the operation.
    UnknownOperation,
    /// The action contradicts the stored outcome.
    Conflict,
}

impl FinalizeState {
    /// Every state in registry order.
    pub const ALL: [Self; 8] = [
        Self::Committed,
        Self::Aborted,
        Self::AlreadyCommitted,
        Self::AlreadyAborted,
        Self::NotPrepared,
        Self::Expired,
        Self::UnknownOperation,
        Self::Conflict,
    ];

    /// Reports whether the state is an accounting-loss or health signal
    /// rather than a normal acknowledgement.
    #[must_use]
    pub const fn is_health_signal(self) -> bool {
        matches!(
            self,
            Self::Expired | Self::UnknownOperation | Self::Conflict
        )
    }
}

/// Receiver acknowledgement of one finalization attempt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizeAck {
    #[serde(rename = "type")]
    tag: FinalizeAckTag,
    /// Negotiated semantic version.
    pub processing_protocol_version: u16,
    /// Stable operation identifier.
    pub operation_id: String,
    /// Echoed action.
    pub action: FinalizeAction,
    /// Resulting state.
    pub state: FinalizeState,
}

impl FinalizeAck {
    /// Builds an acknowledgement.
    #[must_use]
    pub fn new(
        operation_id: impl Into<String>,
        action: FinalizeAction,
        state: FinalizeState,
    ) -> Self {
        Self {
            tag: FinalizeAckTag::FinalizeAck,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            operation_id: operation_id.into(),
            action,
            state,
        }
    }

    /// Checks that this acknowledgement answers `finalize`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::IdentityMismatch`] when the operation
    /// identifier or action differs, and
    /// [`ProtocolError::InvalidFinalization`] when the state is impossible
    /// for the action.
    pub fn validate_against(&self, finalize: &Finalize) -> Result<(), ProtocolError> {
        if self.operation_id != finalize.operation_id() || self.action != finalize.action() {
            return Err(ProtocolError::IdentityMismatch);
        }
        let legal = match self.action {
            FinalizeAction::Commit => !matches!(
                self.state,
                FinalizeState::Aborted | FinalizeState::AlreadyAborted
            ),
            FinalizeAction::Abort => !matches!(
                self.state,
                FinalizeState::Committed | FinalizeState::AlreadyCommitted
            ),
        };
        if legal {
            Ok(())
        } else {
            Err(ProtocolError::InvalidFinalization)
        }
    }
}

impl Message for FinalizeAck {
    const TYPE: &'static str = "finalize_ack";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        bounds::check_identifier(&self.operation_id)?;
        let legal = match self.action {
            FinalizeAction::Commit => !matches!(
                self.state,
                FinalizeState::Aborted | FinalizeState::AlreadyAborted
            ),
            FinalizeAction::Abort => !matches!(
                self.state,
                FinalizeState::Committed | FinalizeState::AlreadyCommitted
            ),
        };
        if legal {
            Ok(())
        } else {
            Err(ProtocolError::InvalidFinalization)
        }
    }
}
