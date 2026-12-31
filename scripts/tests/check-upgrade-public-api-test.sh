#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/upgrade-public-api-test.XXXXXX")
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/public-api.txt"
cat >"$BASELINE" <<'EOF'
[unrelated]
pub struct unrelated::UpgradeRelay

[http-access-runtime]
pub enum http_access_runtime::UpgradeMessageDecision
pub http_access_runtime::UpgradeMessageDecision::Continue(http_access_runtime::UpgradeMessageContinuation)
pub http_access_runtime::UpgradeMessageDecision::Deny
pub http_access_runtime::UpgradeMessageDecision::Error(http_access_runtime::UpgradeMessageHookFailure)
pub http_access_runtime::UpgradeMessageDecision::Synthesize(http_access_runtime::UpgradeSyntheticMessages)
pub struct http_access_runtime::UpgradeMessageBinding
impl http_access_runtime::UpgradeMessageBinding
pub const fn http_access_runtime::UpgradeMessageBinding::on_capacity(&self) -> http_access_runtime::CapacityAction
pub const fn http_access_runtime::UpgradeMessageBinding::decision_budget(&self) -> core::time::Duration
pub fn http_access_runtime::UpgradeMessageBinding::new(http_access_runtime::UpgradeMessageBindingInput) -> core::result::Result<Self, http_access_runtime::UpgradeMessageBindingError>
pub const fn http_access_runtime::UpgradeMessageBinding::observe_synthetic(&self) -> bool
pub const fn http_access_runtime::UpgradeMessageBinding::on_failure(&self) -> http_access_runtime::UpgradeMessageFailureAction
pub const fn http_access_runtime::UpgradeMessageBinding::replacement(&self) -> core::option::Option<http_access_runtime::UpgradeMessageReplacementGrant>
#[non_exhaustive] pub enum http_access_runtime::UpgradeMessageBindingError
pub http_access_runtime::UpgradeMessageBindingError::InvalidReplacementBound
pub http_access_runtime::UpgradeMessageBindingError::InvalidServerBinding
pub http_access_runtime::UpgradeMessageBindingError::MessagesNotDroppable
pub http_access_runtime::UpgradeMessageBindingError::NoDirectionBindings
pub http_access_runtime::UpgradeMessageBindingError::ZeroDecisionBudget
pub struct http_access_runtime::UpgradeMessageBindingInput
pub http_access_runtime::UpgradeMessageBindingInput::decision_budget: core::time::Duration
pub http_access_runtime::UpgradeMessageBindingInput::messages_independently_droppable: bool
pub http_access_runtime::UpgradeMessageBindingInput::observe_synthetic: bool
pub http_access_runtime::UpgradeMessageBindingInput::on_failure: http_access_runtime::UpgradeMessageFailureAction
pub http_access_runtime::UpgradeMessageBindingInput::post_publication: http_access_runtime::UpgradeMessagePostPublication
pub http_access_runtime::UpgradeMessageBindingInput::replacement: core::option::Option<http_access_runtime::UpgradeMessageReplacementGrant>
pub enum http_access_runtime::UpgradeMessageContent
pub http_access_runtime::UpgradeMessageContent::Replace(http_access_runtime::UpgradeMessageReplacement)
pub http_access_runtime::UpgradeMessageContent::Retain
pub struct http_access_runtime::UpgradeMessageContinuation
impl http_access_runtime::UpgradeMessageContinuation
pub fn http_access_runtime::UpgradeMessageContinuation::new(http_access_runtime::UpgradeMessageContent, core::option::Option<alloc::boxed::Box<dyn http_access_runtime::PublicationFence>>) -> Self
pub struct http_access_runtime::UpgradeMessageDeliveryCompletion
impl http_access_runtime::UpgradeMessageDeliveryCompletion
pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::direction(self) -> http_access_runtime::UpgradeMessageDirection
pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::final_revision(self) -> u64
pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::outcome(self) -> http_access_runtime::UpgradeMessageDeliveryOutcome
pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::publication_state(self) -> http_access_runtime::UpgradeMessagePublicationState
pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::sequence(self) -> u64
pub struct http_access_runtime::UpgradeMessageSourceCompletion
impl http_access_runtime::UpgradeMessageSourceCompletion
pub const fn http_access_runtime::UpgradeMessageSourceCompletion::direction(self) -> http_access_runtime::UpgradeMessageDirection
pub const fn http_access_runtime::UpgradeMessageSourceCompletion::outcome(self) -> http_access_runtime::ForwardingSourceOutcome
pub enum http_access_runtime::UpgradeMessageDeliveryOutcome
pub http_access_runtime::UpgradeMessageDeliveryOutcome::Delivered
pub http_access_runtime::UpgradeMessageDeliveryOutcome::Failed
pub enum http_access_runtime::UpgradeMessageDirection
pub http_access_runtime::UpgradeMessageDirection::ClientToUpstream
pub http_access_runtime::UpgradeMessageDirection::UpstreamToClient
pub struct http_access_runtime::UpgradeMessageDirectionProcessing
impl http_access_runtime::UpgradeMessageDirectionProcessing
pub const fn http_access_runtime::UpgradeMessageDirectionProcessing::binding(&self) -> &http_access_runtime::UpgradeMessageBinding
pub fn http_access_runtime::UpgradeMessageDirectionProcessing::new(http_access_runtime::UpgradeMessageBinding, alloc::sync::Arc<dyn http_access_runtime::UpgradeMessageHook>) -> Self
pub enum http_access_runtime::UpgradeMessageFailureAction
pub http_access_runtime::UpgradeMessageFailureAction::Continue
pub http_access_runtime::UpgradeMessageFailureAction::Deny
pub http_access_runtime::UpgradeMessageFailureAction::Error
pub trait http_access_runtime::UpgradeMessageHook: core::marker::Send + core::marker::Sync
pub fn http_access_runtime::UpgradeMessageHook::capacity_skipped(&self, http_access_runtime::UpgradeMessageDirection, u64, u64, http_access_runtime::UpgradeAdmissionDenial)
pub fn http_access_runtime::UpgradeMessageHook::decision_timed_out(&self)
pub fn http_access_runtime::UpgradeMessageHook::delivery_complete(&self, http_access_runtime::UpgradeMessageDeliveryCompletion)
pub fn http_access_runtime::UpgradeMessageHook::process<'a>(&'a self, http_access_runtime::UpgradeMessageControl<'a>, http_access_runtime::UpgradeLogicalMessage<'a>) -> http_access_runtime::BoxFuture<'a, http_access_runtime::UpgradeMessageDecision>
pub fn http_access_runtime::UpgradeMessageHook::source_complete(&self, http_access_runtime::UpgradeMessageSourceCompletion)
pub fn http_access_runtime::UpgradeMessageHook::try_observe(&self, http_access_runtime::UpgradeLogicalMessage<'_>)
pub fn http_access_runtime::UpgradeMessageHook::try_observe_effective(&self, http_access_runtime::UpgradeLogicalMessage<'_>) -> core::option::Option<alloc::boxed::Box<dyn http_access_runtime::PublicationFence>>
#[non_exhaustive] pub enum http_access_runtime::UpgradeMessageHookFailure
pub http_access_runtime::UpgradeMessageHookFailure::AtCapacity
pub http_access_runtime::UpgradeMessageHookFailure::PublicationCapacity(http_access_runtime::BodyStorageChargeError)
pub http_access_runtime::UpgradeMessageHookFailure::ScreeningCapacity(http_access_runtime::BodyStorageChargeError)
pub http_access_runtime::UpgradeMessageHookFailure::Failed
pub http_access_runtime::UpgradeMessageHookFailure::Unavailable
pub struct http_access_runtime::UpgradeMessageLimits
impl http_access_runtime::UpgradeMessageLimits
pub const fn http_access_runtime::UpgradeMessageLimits::allow_permessage_deflate(self) -> bool
pub const fn http_access_runtime::UpgradeMessageLimits::max_frame_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeMessageLimits::max_message_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeMessageLimits::max_synthetic_batch_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeMessageLimits::max_synthetic_message_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeMessageLimits::max_synthetic_messages(self) -> usize
pub fn http_access_runtime::UpgradeMessageLimits::new(usize, usize, usize, usize, usize, bool) -> core::result::Result<Self, http_access_runtime::RuntimeError>
pub struct http_access_runtime::UpgradeMessageObservation
impl http_access_runtime::UpgradeMessageObservation
pub const fn http_access_runtime::UpgradeMessageObservation::direction(&self) -> http_access_runtime::UpgradeMessageDirection
pub const fn http_access_runtime::UpgradeMessageObservation::generation(&self) -> http_access_types::identity::PolicyGeneration
pub const fn http_access_runtime::UpgradeMessageObservation::limits(&self) -> http_access_runtime::UpgradeMessageLimits
pub fn http_access_runtime::UpgradeMessageObservation::new(http_access_runtime::ReceiverProcessingEpochLease, http_access_runtime::UpgradeMessageLimits, http_access_runtime::UpgradeMessageDirection, http_access_runtime::UpgradeMessageObservationView, alloc::sync::Arc<dyn http_access_runtime::UpgradeMessageObserver>, alloc::sync::Arc<dyn http_access_runtime::PassiveObservationAdmission>) -> Self
pub const fn http_access_runtime::UpgradeMessageObservation::view(&self) -> http_access_runtime::UpgradeMessageObservationView
#[non_exhaustive] pub enum http_access_runtime::UpgradeMessageObservationBindingError
pub http_access_runtime::UpgradeMessageObservationBindingError::DirectionMismatch
pub http_access_runtime::UpgradeMessageObservationBindingError::NoDirectionBindings
pub http_access_runtime::UpgradeMessageObservationBindingError::ViewMismatch
pub struct http_access_runtime::UpgradeMessageObservationGap
impl http_access_runtime::UpgradeMessageObservationGap
pub const fn http_access_runtime::UpgradeMessageObservationGap::reason(self) -> http_access_runtime::UpgradeMessageObservationGapReason
pub const fn http_access_runtime::UpgradeMessageObservationGap::sequence(self) -> core::option::Option<u64>
pub const fn http_access_runtime::UpgradeMessageObservationGap::view(self) -> http_access_runtime::UpgradeMessageObservationView
#[non_exhaustive] pub enum http_access_runtime::UpgradeMessageObservationGapReason
pub http_access_runtime::UpgradeMessageObservationGapReason::Allocation
pub http_access_runtime::UpgradeMessageObservationGapReason::AtCapacity
pub http_access_runtime::UpgradeMessageObservationGapReason::InvalidMessage
pub http_access_runtime::UpgradeMessageObservationGapReason::Oversize
pub http_access_runtime::UpgradeMessageObservationGapReason::UnsupportedCoding
pub enum http_access_runtime::UpgradeMessageObservationView
pub http_access_runtime::UpgradeMessageObservationView::Effective
pub http_access_runtime::UpgradeMessageObservationView::Source
pub struct http_access_runtime::UpgradeMessageObservations
impl http_access_runtime::UpgradeMessageObservations
pub fn http_access_runtime::UpgradeMessageObservations::new(http_access_runtime::UpgradeMessageObservationsInput) -> core::result::Result<Self, http_access_runtime::UpgradeMessageObservationBindingError>
pub struct http_access_runtime::UpgradeMessageObservationsInput
pub http_access_runtime::UpgradeMessageObservationsInput::client: core::option::Option<http_access_runtime::UpgradeMessageObservation>
pub http_access_runtime::UpgradeMessageObservationsInput::server: core::option::Option<http_access_runtime::UpgradeMessageObservation>
pub trait http_access_runtime::UpgradeMessageObserver: core::marker::Send + core::marker::Sync
pub fn http_access_runtime::UpgradeMessageObserver::observation_gap(&self, http_access_runtime::UpgradeMessageObservationGap)
pub fn http_access_runtime::UpgradeMessageObserver::source_complete(&self, http_access_runtime::UpgradeMessageSourceCompletion)
pub fn http_access_runtime::UpgradeMessageObserver::try_observe_effective(&self, http_access_runtime::UpgradeLogicalMessage<'_>) -> bool
pub fn http_access_runtime::UpgradeMessageObserver::try_observe_source(&self, http_access_runtime::UpgradeLogicalMessage<'_>) -> bool
pub fn http_access_runtime::UpgradeMessageObserver::try_view_complete(&self, http_access_runtime::UpgradeMessageDeliveryCompletion) -> bool
pub enum http_access_runtime::UpgradeMessageOrigin
pub http_access_runtime::UpgradeMessageOrigin::Peer
pub http_access_runtime::UpgradeMessageOrigin::Proxy
pub enum http_access_runtime::UpgradeMessagePostPublication
pub http_access_runtime::UpgradeMessagePostPublication::Close
pub http_access_runtime::UpgradeMessagePostPublication::DropMessage
pub http_access_runtime::UpgradeMessagePostPublication::Synthesize(http_access_runtime::UpgradeSyntheticMessages)
pub struct http_access_runtime::UpgradeMessageProcessing
impl http_access_runtime::UpgradeMessageProcessing
pub const fn http_access_runtime::UpgradeMessageProcessing::client_binding(&self) -> core::option::Option<&http_access_runtime::UpgradeMessageBinding>
pub const fn http_access_runtime::UpgradeMessageProcessing::generation(&self) -> http_access_types::identity::PolicyGeneration
pub const fn http_access_runtime::UpgradeMessageProcessing::limits(&self) -> http_access_runtime::UpgradeMessageLimits
pub fn http_access_runtime::UpgradeMessageProcessing::new(http_access_runtime::ReceiverProcessingEpochLease, http_access_runtime::UpgradeMessageLimits, http_access_runtime::UpgradeMessageProcessingInput) -> core::result::Result<Self, http_access_runtime::UpgradeMessageBindingError>
pub const fn http_access_runtime::UpgradeMessageProcessing::server_binding(&self) -> core::option::Option<&http_access_runtime::UpgradeMessageBinding>
pub struct http_access_runtime::UpgradeMessageProcessingInput
pub http_access_runtime::UpgradeMessageProcessingInput::client: core::option::Option<http_access_runtime::UpgradeMessageDirectionProcessing>
pub http_access_runtime::UpgradeMessageProcessingInput::server: core::option::Option<http_access_runtime::UpgradeMessageDirectionProcessing>
pub enum http_access_runtime::UpgradeMessagePublicationState
pub http_access_runtime::UpgradeMessagePublicationState::NotPublished
pub http_access_runtime::UpgradeMessagePublicationState::PublicationStarted
pub struct http_access_runtime::UpgradeMessageReplacement
impl http_access_runtime::UpgradeMessageReplacement
pub const fn http_access_runtime::UpgradeMessageReplacement::basis_revision(&self) -> u64
pub fn http_access_runtime::UpgradeMessageReplacement::new(u64, http_access_runtime::ProcessingPayload) -> Self
pub struct http_access_runtime::UpgradeMessageReplacementGrant
impl http_access_runtime::UpgradeMessageReplacementGrant
pub const fn http_access_runtime::UpgradeMessageReplacementGrant::max_bytes(self) -> usize
pub fn http_access_runtime::UpgradeMessageReplacementGrant::new(usize) -> core::result::Result<Self, http_access_runtime::UpgradeMessageBindingError>
pub enum http_access_runtime::UpgradeSyntheticAfter
pub http_access_runtime::UpgradeSyntheticAfter::Close
pub http_access_runtime::UpgradeSyntheticAfter::KeepOpen
pub struct http_access_runtime::UpgradeSyntheticMessage
impl http_access_runtime::UpgradeSyntheticMessage
pub fn http_access_runtime::UpgradeSyntheticMessage::binary(alloc::vec::Vec<u8>) -> Self
pub const fn http_access_runtime::UpgradeSyntheticMessage::class(&self) -> http_access_redaction::contracts::PayloadClass
pub fn http_access_runtime::UpgradeSyntheticMessage::payload(&self) -> &[u8]
pub fn http_access_runtime::UpgradeSyntheticMessage::text(alloc::vec::Vec<u8>) -> core::result::Result<Self, http_access_runtime::RuntimeError>
pub struct http_access_runtime::UpgradeSyntheticMessages
impl http_access_runtime::UpgradeSyntheticMessages
pub const fn http_access_runtime::UpgradeSyntheticMessages::after(&self) -> http_access_runtime::UpgradeSyntheticAfter
pub fn http_access_runtime::UpgradeSyntheticMessages::messages(&self) -> &[http_access_runtime::UpgradeSyntheticMessage]
pub fn http_access_runtime::UpgradeSyntheticMessages::new(alloc::vec::Vec<http_access_runtime::UpgradeSyntheticMessage>, http_access_runtime::UpgradeSyntheticAfter) -> core::result::Result<Self, http_access_runtime::RuntimeError>
#[non_exhaustive] pub enum http_access_runtime::UpgradeAdmissionStage
pub http_access_runtime::UpgradeAdmissionStage::ProtectedWebSocketMessage
pub http_access_runtime::UpgradeAdmissionStage::Upgrade
#[non_exhaustive] pub enum http_access_runtime::UpgradeLimitingResource
pub http_access_runtime::UpgradeLimitingResource::ActiveUpgrades
pub http_access_runtime::UpgradeLimitingResource::Allocator
pub http_access_runtime::UpgradeLimitingResource::FixedUpgradeBufferBytes
pub http_access_runtime::UpgradeLimitingResource::ProtectedWebSocketMessageBytes
pub http_access_runtime::UpgradeLimitingResource::ProtectedWebSocketMessages
#[non_exhaustive] pub enum http_access_runtime::UpgradeResourceScope
pub http_access_runtime::UpgradeResourceScope::Global
pub http_access_runtime::UpgradeResourceScope::QuotaSubject
#[non_exhaustive] pub enum http_access_runtime::UpgradeResourceUnit
pub http_access_runtime::UpgradeResourceUnit::Bytes
pub http_access_runtime::UpgradeResourceUnit::Messages
pub http_access_runtime::UpgradeResourceUnit::Upgrades
pub struct http_access_runtime::UpgradeAdmissionDenial
impl http_access_runtime::UpgradeAdmissionDenial
pub const fn http_access_runtime::UpgradeAdmissionDenial::allocator_unavailable(http_access_runtime::UpgradeAdmissionStage, usize) -> Self
pub const fn http_access_runtime::UpgradeAdmissionDenial::configured_limit(self) -> core::option::Option<usize>
pub const fn http_access_runtime::UpgradeAdmissionDenial::current_usage(self) -> core::option::Option<usize>
pub const fn http_access_runtime::UpgradeAdmissionDenial::new(http_access_runtime::UpgradeAdmissionStage, http_access_runtime::UpgradeLimitingResource, http_access_runtime::UpgradeResourceScope, usize, usize, usize, http_access_runtime::UpgradeResourceUnit) -> Self
pub const fn http_access_runtime::UpgradeAdmissionDenial::requested(self) -> usize
pub const fn http_access_runtime::UpgradeAdmissionDenial::resource(self) -> http_access_runtime::UpgradeLimitingResource
pub const fn http_access_runtime::UpgradeAdmissionDenial::scope(self) -> http_access_runtime::UpgradeResourceScope
pub const fn http_access_runtime::UpgradeAdmissionDenial::stage(self) -> http_access_runtime::UpgradeAdmissionStage
pub const fn http_access_runtime::UpgradeAdmissionDenial::unit(self) -> http_access_runtime::UpgradeResourceUnit
pub trait http_access_runtime::UpgradeAdmissionObserver: core::marker::Send + core::marker::Sync
pub fn http_access_runtime::UpgradeAdmissionObserver::admission_denied(&self, http_access_runtime::UpgradeAdmissionDenial)
pub trait http_access_runtime::UpgradeMessageAccounting: core::marker::Send + core::marker::Sync
pub fn http_access_runtime::UpgradeMessageAccounting::release(&self, usize)
pub fn http_access_runtime::UpgradeMessageAccounting::try_charge(&self, usize) -> core::result::Result<(), http_access_runtime::UpgradeAdmissionDenial>
pub trait http_access_runtime::UpgradeResourceAdmission: core::marker::Send + core::marker::Sync
pub fn http_access_runtime::UpgradeResourceAdmission::try_acquire_upgrade(&self) -> core::result::Result<alloc::boxed::Box<dyn core::marker::Send>, http_access_runtime::UpgradeAdmissionDenial>
pub fn http_access_runtime::UpgradeResourceAdmission::try_begin_protected_message(&self) -> core::result::Result<alloc::boxed::Box<dyn http_access_runtime::UpgradeMessageAccounting>, http_access_runtime::UpgradeAdmissionDenial>
pub struct http_access_runtime::UpgradeFixedBufferProjection
impl http_access_runtime::UpgradeFixedBufferProjection
pub const fn http_access_runtime::UpgradeFixedBufferProjection::codec_workspace_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeFixedBufferProjection::control_buffer_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeFixedBufferProjection::matcher_scratch_bytes(self) -> usize
pub fn http_access_runtime::UpgradeFixedBufferProjection::new(usize, core::option::Option<&http_access_redaction::engine::RedactionProfile>, core::option::Option<http_access_runtime::UpgradeMessageLimits>, core::option::Option<http_access_runtime::UpgradeMessageLimits>) -> core::result::Result<Self, http_access_runtime::UpgradeFixedBufferProjectionError>
pub fn http_access_runtime::UpgradeFixedBufferProjection::new_projected(usize, core::option::Option<(http_access_redaction::contracts::RedactionLimits, http_access_redaction::contracts::RedactionProjection)>, core::option::Option<http_access_runtime::UpgradeMessageLimits>, core::option::Option<http_access_runtime::UpgradeMessageLimits>) -> core::result::Result<Self, http_access_runtime::UpgradeFixedBufferProjectionError>
pub const fn http_access_runtime::UpgradeFixedBufferProjection::relay_buffer_bytes(self) -> usize
pub const fn http_access_runtime::UpgradeFixedBufferProjection::total_bytes(self) -> usize
#[non_exhaustive] pub enum http_access_runtime::UpgradeFixedBufferProjectionError
pub http_access_runtime::UpgradeFixedBufferProjectionError::Overflow
#[non_exhaustive] pub enum http_access_runtime::UpgradeAdmissionPlanError
pub http_access_runtime::UpgradeAdmissionPlanError::FixedProjectionOverflow
pub http_access_runtime::UpgradeAdmissionPlanError::MessageObservationMismatch
pub http_access_runtime::UpgradeAdmissionPlanError::MessageProcessingMismatch
pub http_access_runtime::UpgradeAdmissionPlanError::OpaqueWireRedaction
pub http_access_runtime::UpgradeAdmissionPlanError::RedactionMismatch
pub http_access_runtime::UpgradeAdmissionPlanError::UpgradeDenied
pub http_access_runtime::UpgradeAdmissionPlanError::ZeroIdleTimeout
#[non_exhaustive] pub enum http_access_runtime::UpgradeRuntimeError
pub http_access_runtime::UpgradeRuntimeError::BaselineCapacityOverflow
pub http_access_runtime::UpgradeRuntimeError::InsufficientBaselineCapacity
pub http_access_runtime::UpgradeRuntimeError::LifetimeOverflow
pub http_access_runtime::UpgradeRuntimeError::RelayCapacityOverflow
pub http_access_runtime::UpgradeRuntimeError::RuntimeUnavailable
pub http_access_runtime::UpgradeRuntimeError::ZeroActiveUpgrades
pub http_access_runtime::UpgradeRuntimeError::ZeroBufferBytes
pub http_access_runtime::UpgradeRuntimeError::ZeroLifetime
pub http_access_runtime::UpgradeRuntimeError::ZeroRelayBufferBytes
#[non_exhaustive] pub enum http_access_runtime::UpgradeTerminalCause
pub http_access_runtime::UpgradeTerminalCause::Cancelled
pub http_access_runtime::UpgradeTerminalCause::DownstreamWriteFailed
pub http_access_runtime::UpgradeTerminalCause::IdleTimeout
pub http_access_runtime::UpgradeTerminalCause::LifetimeExpired
pub http_access_runtime::UpgradeTerminalCause::PeerClosed
pub http_access_runtime::UpgradeTerminalCause::RelayError
pub http_access_runtime::UpgradeTerminalCause::SetupFailed
pub http_access_runtime::UpgradeTerminalCause::Shutdown
pub enum http_access_runtime::UpgradeCaptureDirection
pub http_access_runtime::UpgradeCaptureDirection::ClientToUpstream
pub http_access_runtime::UpgradeCaptureDirection::UpstreamToClient
pub enum http_access_runtime::UpgradeCaptureCompletion
pub http_access_runtime::UpgradeCaptureCompletion::Complete
pub http_access_runtime::UpgradeCaptureCompletion::Incomplete
pub struct http_access_runtime::UpgradeAdmissionPlan
impl http_access_runtime::UpgradeAdmissionPlan
pub fn http_access_runtime::UpgradeAdmissionPlan::new(&http_access_types::plan::ForwardingPlan, core::option::Option<http_access_redaction::engine::RedactionProfile>, core::option::Option<http_access_runtime::UpgradeMessageProcessing>, core::option::Option<http_access_runtime::UpgradeMessageObservations>, alloc::sync::Arc<dyn http_access_runtime::UpgradeResourceAdmission>, alloc::sync::Arc<dyn http_access_runtime::UpgradeAdmissionObserver>) -> core::result::Result<Self, http_access_runtime::UpgradeAdmissionPlanError>
impl core::fmt::Debug for http_access_runtime::UpgradeAdmissionPlan
pub trait http_access_runtime::UpgradeCaptureAttempt: core::marker::Send
pub fn http_access_runtime::UpgradeCaptureAttempt::finish(alloc::boxed::Box<Self>, http_access_runtime::UpgradeCaptureCompletion)
pub fn http_access_runtime::UpgradeCaptureAttempt::omit_body(&mut self)
pub fn http_access_runtime::UpgradeCaptureAttempt::try_begin_frame(&mut self, usize) -> bool
pub fn http_access_runtime::UpgradeCaptureAttempt::try_push_fragment(&mut self, &[u8]) -> bool
pub trait http_access_runtime::UpgradeCaptureFactory: core::marker::Send + core::marker::Sync
pub fn http_access_runtime::UpgradeCaptureFactory::try_begin(&self, http_access_runtime::UpgradeCaptureMessage) -> core::option::Option<alloc::boxed::Box<dyn http_access_runtime::UpgradeCaptureAttempt>>
pub struct http_access_runtime::UpgradeCaptureMessage
impl http_access_runtime::UpgradeCaptureMessage
pub const fn http_access_runtime::UpgradeCaptureMessage::class(self) -> http_access_redaction::contracts::PayloadClass
pub const fn http_access_runtime::UpgradeCaptureMessage::compressed(self) -> bool
pub const fn http_access_runtime::UpgradeCaptureMessage::direction(self) -> http_access_runtime::UpgradeCaptureDirection
pub const fn http_access_runtime::UpgradeCaptureMessage::deflate_context_takeover(self) -> bool
pub const fn http_access_runtime::UpgradeCaptureMessage::deflate_window_bits(self) -> core::option::Option<u8>
pub const fn http_access_runtime::UpgradeCaptureMessage::sequence(self) -> u64
pub struct http_access_runtime::UpgradeRuntime
impl http_access_runtime::UpgradeRuntime
pub fn http_access_runtime::UpgradeRuntime::activate(http_access_runtime::UpgradeRuntimeLimits) -> core::result::Result<alloc::sync::Arc<Self>, http_access_runtime::UpgradeRuntimeError>
pub fn http_access_runtime::UpgradeRuntime::begin_shutdown(&self, core::option::Option<std::time::Instant>)
pub fn http_access_runtime::UpgradeRuntime::limits(&self) -> http_access_runtime::UpgradeRuntimeLimits
pub async fn http_access_runtime::UpgradeRuntime::shutdown_and_wait(&self, core::option::Option<std::time::Instant>)
pub struct http_access_runtime::UpgradeRuntimeLimits
impl http_access_runtime::UpgradeRuntimeLimits
pub fn http_access_runtime::UpgradeRuntimeLimits::max_active_upgrades(self) -> usize
pub fn http_access_runtime::UpgradeRuntimeLimits::max_fixed_upgrade_buffer_bytes(self) -> usize
pub fn http_access_runtime::UpgradeRuntimeLimits::max_upgrade_lifetime(self) -> core::time::Duration
pub fn http_access_runtime::UpgradeRuntimeLimits::new(usize, usize, usize, core::time::Duration) -> Self
pub fn http_access_runtime::UpgradeRuntimeLimits::relay_buffer_bytes(self) -> usize

[unrelated-after]
pub struct unrelated_after::UpgradeRuntimeV4
EOF

runner() {
    UPGRADE_API_BASELINE=$1 "$ROOT/scripts/check-upgrade-public-api.py"
}

runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'C05 upgrade public API boundary passed (48 operational types, 6 sanitized errors, 102 exact methods)' \
    "$TEST_ROOT/pass.log"

expect_failure() {
    local baseline=$1
    local description=$2
    local expected=$3
    if runner "$baseline" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    if ! grep -Fq -- "$expected" "$TEST_ROOT/failure.log"; then
        printf '%s failed for the wrong reason; expected: %s\n' \
            "$description" "$expected" >&2
        cat "$TEST_ROOT/failure.log" >&2
        exit 1
    fi
}

mutate() {
    local name=$1
    cp "$BASELINE" "$TEST_ROOT/$name.txt"
    printf '%s' "$TEST_ROOT/$name.txt"
}

missing=$(mutate missing)
sed -i '/pub struct http_access_runtime::UpgradeRuntimeLimits/d' "$missing"
expect_failure "$missing" 'missing operational surface type' \
    'expected exactly one public struct declaration for UpgradeRuntimeLimits; found 0'

relay=$(mutate relay)
sed -i '/pub struct http_access_runtime::UpgradeRuntime/i\pub struct http_access_runtime::UpgradeRelay' "$relay"
expect_failure "$relay" 'public relay implementation type' \
    'unexpected upgrade runtime type: UpgradeRelay'

unreviewed=$(mutate unreviewed)
sed -i '/pub struct http_access_runtime::UpgradeRuntime/i\pub struct http_access_runtime::UpgradeFutureProjection' "$unreviewed"
expect_failure "$unreviewed" 'unreviewed Upgrade-prefixed type' \
    'unexpected upgrade runtime type: UpgradeFutureProjection'

websocket_relay=$(mutate websocket-relay)
sed -i '/pub struct http_access_runtime::UpgradeRuntime/i\pub struct http_access_runtime::WebSocketRelay' "$websocket_relay"
expect_failure "$websocket_relay" 'public WebSocket relay implementation type' \
    'unexpected upgrade runtime type: WebSocketRelay'

clone=$(mutate clone)
sed -i '/impl core::fmt::Debug for http_access_runtime::UpgradeAdmissionPlan/i\impl core::clone::Clone for http_access_runtime::UpgradeAdmissionPlan' "$clone"
expect_failure "$clone" 'cloneable admission plan' \
    'Clone API is forbidden for UpgradeAdmissionPlan'

supertrait=$(mutate supertrait)
sed -i 's/UpgradeCaptureFactory: core::marker::Send + core::marker::Sync/UpgradeCaptureFactory: core::marker::Send/' "$supertrait"
expect_failure "$supertrait" 'capture factory without Sync' \
    'unexpected UpgradeCaptureFactory declaration'

message_hook=$(mutate message-hook)
sed -i 's/UpgradeMessageHook: core::marker::Send + core::marker::Sync/UpgradeMessageHook: core::marker::Send/' "$message_hook"
expect_failure "$message_hook" 'message hook without Sync' \
    'unexpected UpgradeMessageHook declaration'

replacement_shape=$(mutate replacement-shape)
sed -i 's/UpgradeMessageContent::Replace(http_access_runtime::UpgradeMessageReplacement)/UpgradeMessageContent::Replace(alloc::vec::Vec<u8>)/' \
    "$replacement_shape"
expect_failure "$replacement_shape" 'client replacement with an unreviewed payload shape' \
    'unexpected upgrade public enum variant shape'

replacement_clone=$(mutate replacement-clone)
sed -i '/impl http_access_runtime::UpgradeMessageReplacement$/i\impl core::clone::Clone for http_access_runtime::UpgradeMessageReplacement' \
    "$replacement_clone"
expect_failure "$replacement_clone" 'cloneable replacement candidate' \
    'Clone API is forbidden for UpgradeMessageReplacement'

droppable=$(mutate droppable)
sed -i '/UpgradeMessageBindingError::MessagesNotDroppable/d' "$droppable"
expect_failure "$droppable" 'binding without the droppable-declaration check' \
    'missing required UpgradeMessageBindingError variant: MessagesNotDroppable'

processing_clone=$(mutate processing-clone)
sed -i '/impl http_access_runtime::UpgradeMessageProcessing/i\impl core::clone::Clone for http_access_runtime::UpgradeMessageProcessing' \
    "$processing_clone"
expect_failure "$processing_clone" 'cloneable generation-bound message processing' \
    'Clone API is forbidden for UpgradeMessageProcessing'

batch_bound=$(mutate batch-bound)
sed -i '/UpgradeMessageLimits::max_synthetic_batch_bytes/d' "$batch_bound"
expect_failure "$batch_bound" 'message limits without aggregate synthesis bound' \
    'missing required UpgradeMessageLimits API'

synthesis_shape=$(mutate synthesis-shape)
sed -i 's/UpgradeMessageDecision::Synthesize(http_access_runtime::UpgradeSyntheticMessages)/UpgradeMessageDecision::Synthesize(alloc::vec::Vec<u8>)/' \
    "$synthesis_shape"
expect_failure "$synthesis_shape" 'client synthesis with an unreviewed payload shape' \
    'unexpected upgrade public enum variant shape'

processing_mismatch=$(mutate processing-mismatch)
sed -i '/UpgradeAdmissionPlanError::MessageProcessingMismatch/d' "$processing_mismatch"
expect_failure "$processing_mismatch" 'admission plan without exact processing mismatch' \
    'missing required UpgradeAdmissionPlanError variant: MessageProcessingMismatch'

completion=$(mutate completion)
sed -i '/UpgradeCaptureCompletion::Incomplete/d' "$completion"
expect_failure "$completion" 'capture completion without incomplete state' \
    'missing required UpgradeCaptureCompletion variant: Incomplete'

finish=$(mutate finish)
sed -i 's/, http_access_runtime::UpgradeCaptureCompletion)//' "$finish"
expect_failure "$finish" 'capture finish without explicit completion state' \
    'missing required UpgradeCaptureAttempt API'

omit=$(mutate omit)
sed -i '/UpgradeCaptureAttempt::omit_body/d' "$omit"
expect_failure "$omit" 'capture attempt without explicit body omission' \
    'missing required UpgradeCaptureAttempt API'

fixed_projection=$(mutate fixed-projection)
sed -i '/UpgradeFixedBufferProjection::total_bytes/d' "$fixed_projection"
expect_failure "$fixed_projection" 'fixed projection without complete total' \
    'missing required UpgradeFixedBufferProjection API'

capacity_policy=$(mutate missing-capacity-policy)
sed -i '/UpgradeMessageBinding::on_capacity/d' "$capacity_policy"
expect_failure "$capacity_policy" 'missing explicit capacity policy' \
    'missing required UpgradeMessageBinding API'

publication_capacity=$(mutate missing-publication-capacity)
sed -i '/UpgradeMessageHookFailure::PublicationCapacity/d' "$publication_capacity"
expect_failure "$publication_capacity" 'missing terminal publication capacity failure' \
    'missing required UpgradeMessageHookFailure variant: PublicationCapacity'

legacy_projection=$(mutate legacy-projection)
sed -i '/pub struct http_access_runtime::UpgradeRuntime/i\pub struct http_access_runtime::UpgradeProtectedMessageBufferProjection' "$legacy_projection"
expect_failure "$legacy_projection" 'restored speculative message projection' \
    'unexpected upgrade runtime type: UpgradeProtectedMessageBufferProjection'

uncharged_replacement=$(mutate uncharged-replacement)
sed -i 's/UpgradeMessageReplacement::new(u64, http_access_runtime::ProcessingPayload)/UpgradeMessageReplacement::new(u64, alloc::vec::Vec<u8>)/' "$uncharged_replacement"
expect_failure "$uncharged_replacement" 'uncharged replacement constructor' \
    'unexpected UpgradeMessageReplacement API'


message_accounting=$(mutate message-accounting)
sed -i '/UpgradeMessageAccounting::release/d' "$message_accounting"
expect_failure "$message_accounting" 'protected-message authority without exact release' \
    'missing required UpgradeMessageAccounting API'

allocator_denial=$(mutate allocator-denial)
sed -i '/UpgradeAdmissionDenial::allocator_unavailable/d' "$allocator_denial"
expect_failure "$allocator_denial" 'allocator denial without unavailable-capacity semantics' \
    'missing required UpgradeAdmissionDenial API'

transport=$(mutate transport)
sed -i '/UpgradeRuntime::limits/i\pub fn http_access_runtime::UpgradeRuntime::raw_transport(&self) -> hyper::upgrade::Upgraded' "$transport"
expect_failure "$transport" 'concrete transport signature' \
    'upgrade API exposes forbidden concrete detail'

raw=$(mutate raw)
sed -i '/UpgradeAdmissionPlan::new/a\pub fn http_access_runtime::UpgradeAdmissionPlan::into_inner(self) -> http_access_types::plan::ForwardingPlan' "$raw"
expect_failure "$raw" 'raw admission-plan extraction method' \
    'unexpected UpgradeAdmissionPlan API'

fields=$(mutate fields)
sed -i 's/UpgradeRuntimeError::ZeroLifetime$/UpgradeRuntimeError::ZeroLifetime(usize)/' "$fields"
expect_failure "$fields" 'error variant with unsanitized fields' \
    'unexpected upgrade public enum variant shape'

versioned=$(mutate versioned)
sed -i '/pub struct http_access_runtime::UpgradeRuntimeLimits/i\pub type http_access_runtime::UpgradeRuntimeV3 = http_access_runtime::UpgradeRuntime' "$versioned"
expect_failure "$versioned" 'versioned upgrade alias' \
    'versioned upgrade API name is forbidden'

vacant="$TEST_ROOT/vacant.txt"
printf '[http-access-runtime]\n' >"$vacant"
expect_failure "$vacant" 'vacuous empty runtime section' \
    'expected exactly 48 operational upgrade surface types; found 0'

printf 'C05 upgrade public API mutation tests passed\n'
