#!/usr/bin/env python3
"""Check the public, transport-neutral upgrade runtime API boundary."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path


PACKAGE = "http-access-runtime"
PREFIX = "http_access_runtime::"
TYPE_KINDS = {
    "UpgradeMessageDecision": "enum",
    "UpgradeMessageBinding": "struct",
    "UpgradeMessageBindingError": "enum",
    "UpgradeMessageBindingInput": "struct",
    "UpgradeMessageContent": "enum",
    "UpgradeMessageContinuation": "struct",
    "UpgradeMessageDeliveryCompletion": "struct",
    "UpgradeMessageDeliveryOutcome": "enum",
    "UpgradeMessageDirection": "enum",
    "UpgradeMessageDirectionProcessing": "struct",
    "UpgradeMessageFailureAction": "enum",
    "UpgradeMessageHook": "trait",
    "UpgradeMessageHookFailure": "enum",
    "UpgradeMessageLimits": "struct",
    "UpgradeMessageObservation": "struct",
    "UpgradeMessageObservationBindingError": "enum",
    "UpgradeMessageObservationGap": "struct",
    "UpgradeMessageObservationGapReason": "enum",
    "UpgradeMessageObservationView": "enum",
    "UpgradeMessageObservations": "struct",
    "UpgradeMessageObservationsInput": "struct",
    "UpgradeMessageObserver": "trait",
    "UpgradeMessageOrigin": "enum",
    "UpgradeMessagePostPublication": "enum",
    "UpgradeMessageProcessing": "struct",
    "UpgradeMessageProcessingInput": "struct",
    "UpgradeMessagePublicationState": "enum",
    "UpgradeMessageReplacement": "struct",
    "UpgradeMessageReplacementGrant": "struct",
    "UpgradeMessageSourceCompletion": "struct",
    "UpgradeSyntheticAfter": "enum",
    "UpgradeSyntheticMessage": "struct",
    "UpgradeSyntheticMessages": "struct",
    "UpgradeRuntimeLimits": "struct",
    "UpgradeRuntime": "struct",
    "UpgradeAdmissionPlan": "struct",
    "UpgradeAdmissionDenial": "struct",
    "UpgradeAdmissionObserver": "trait",
    "UpgradeAdmissionStage": "enum",
    "UpgradeLimitingResource": "enum",
    "UpgradeMessageAccounting": "trait",
    "UpgradeResourceAdmission": "trait",
    "UpgradeResourceScope": "enum",
    "UpgradeResourceUnit": "enum",
    "UpgradeFixedBufferProjection": "struct",
    "UpgradeFixedBufferProjectionError": "enum",
    "UpgradeCaptureFactory": "trait",
    "UpgradeCaptureAttempt": "trait",
    "UpgradeCaptureCompletion": "enum",
    "UpgradeCaptureMessage": "struct",
    "UpgradeCaptureDirection": "enum",
    "UpgradeAdmissionPlanError": "enum",
    "UpgradeRuntimeError": "enum",
    "UpgradeTerminalCause": "enum",
}
SANITIZED_ERRORS = {
    "UpgradeAdmissionPlanError",
    "UpgradeFixedBufferProjectionError",
    "UpgradeMessageBindingError",
    "UpgradeMessageHookFailure",
    "UpgradeMessageObservationBindingError",
    "UpgradeRuntimeError",
}
OPERATIONAL_TYPES = set(TYPE_KINDS) - SANITIZED_ERRORS
CLONE_FORBIDDEN = {
    "UpgradeAdmissionPlan",
    "UpgradeMessageDecision",
    "UpgradeMessageBinding",
    "UpgradeMessageBindingInput",
    "UpgradeMessageContent",
    "UpgradeMessageContinuation",
    "UpgradeMessageDirectionProcessing",
    "UpgradeMessagePostPublication",
    "UpgradeMessageProcessing",
    "UpgradeMessageProcessingInput",
    "UpgradeMessageObservation",
    "UpgradeMessageObservations",
    "UpgradeMessageObservationsInput",
    "UpgradeMessageReplacement",
    "UpgradeSyntheticMessage",
    "UpgradeSyntheticMessages",
}

EXPECTED_DECLARATIONS = {
    "UpgradeMessageDecision": (
        "pub enum http_access_runtime::UpgradeMessageDecision"
    ),
    "UpgradeMessageBinding": "pub struct http_access_runtime::UpgradeMessageBinding",
    "UpgradeMessageBindingError": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeMessageBindingError"
    ),
    "UpgradeMessageBindingInput": (
        "pub struct http_access_runtime::UpgradeMessageBindingInput"
    ),
    "UpgradeMessageContent": "pub enum http_access_runtime::UpgradeMessageContent",
    "UpgradeMessageContinuation": (
        "pub struct http_access_runtime::UpgradeMessageContinuation"
    ),
    "UpgradeMessageDeliveryCompletion": (
        "pub struct http_access_runtime::UpgradeMessageDeliveryCompletion"
    ),
    "UpgradeMessageDeliveryOutcome": (
        "pub enum http_access_runtime::UpgradeMessageDeliveryOutcome"
    ),
    "UpgradeMessageDirection": "pub enum http_access_runtime::UpgradeMessageDirection",
    "UpgradeMessageDirectionProcessing": (
        "pub struct http_access_runtime::UpgradeMessageDirectionProcessing"
    ),
    "UpgradeMessageFailureAction": (
        "pub enum http_access_runtime::UpgradeMessageFailureAction"
    ),
    "UpgradeMessageHook": (
        "pub trait http_access_runtime::UpgradeMessageHook: "
        "core::marker::Send + core::marker::Sync"
    ),
    "UpgradeMessageHookFailure": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeMessageHookFailure"
    ),
    "UpgradeMessageLimits": "pub struct http_access_runtime::UpgradeMessageLimits",
    "UpgradeMessageObservation": (
        "pub struct http_access_runtime::UpgradeMessageObservation"
    ),
    "UpgradeMessageObservationBindingError": (
        "#[non_exhaustive] pub enum "
        "http_access_runtime::UpgradeMessageObservationBindingError"
    ),
    "UpgradeMessageObservationGap": (
        "pub struct http_access_runtime::UpgradeMessageObservationGap"
    ),
    "UpgradeMessageObservationGapReason": (
        "#[non_exhaustive] pub enum "
        "http_access_runtime::UpgradeMessageObservationGapReason"
    ),
    "UpgradeMessageObservationView": (
        "pub enum http_access_runtime::UpgradeMessageObservationView"
    ),
    "UpgradeMessageObservations": (
        "pub struct http_access_runtime::UpgradeMessageObservations"
    ),
    "UpgradeMessageObservationsInput": (
        "pub struct http_access_runtime::UpgradeMessageObservationsInput"
    ),
    "UpgradeMessageObserver": (
        "pub trait http_access_runtime::UpgradeMessageObserver: "
        "core::marker::Send + core::marker::Sync"
    ),
    "UpgradeMessageOrigin": "pub enum http_access_runtime::UpgradeMessageOrigin",
    "UpgradeMessagePostPublication": (
        "pub enum http_access_runtime::UpgradeMessagePostPublication"
    ),
    "UpgradeMessageProcessing": (
        "pub struct http_access_runtime::UpgradeMessageProcessing"
    ),
    "UpgradeMessageProcessingInput": (
        "pub struct http_access_runtime::UpgradeMessageProcessingInput"
    ),
    "UpgradeMessagePublicationState": (
        "pub enum http_access_runtime::UpgradeMessagePublicationState"
    ),
    "UpgradeMessageReplacement": (
        "pub struct http_access_runtime::UpgradeMessageReplacement"
    ),
    "UpgradeMessageReplacementGrant": (
        "pub struct http_access_runtime::UpgradeMessageReplacementGrant"
    ),
    "UpgradeMessageSourceCompletion": (
        "pub struct http_access_runtime::UpgradeMessageSourceCompletion"
    ),
    "UpgradeSyntheticAfter": "pub enum http_access_runtime::UpgradeSyntheticAfter",
    "UpgradeSyntheticMessage": "pub struct http_access_runtime::UpgradeSyntheticMessage",
    "UpgradeSyntheticMessages": "pub struct http_access_runtime::UpgradeSyntheticMessages",
    "UpgradeRuntimeLimits": "pub struct http_access_runtime::UpgradeRuntimeLimits",
    "UpgradeRuntime": "pub struct http_access_runtime::UpgradeRuntime",
    "UpgradeAdmissionPlan": "pub struct http_access_runtime::UpgradeAdmissionPlan",
    "UpgradeAdmissionDenial": "pub struct http_access_runtime::UpgradeAdmissionDenial",
    "UpgradeAdmissionObserver": (
        "pub trait http_access_runtime::UpgradeAdmissionObserver: "
        "core::marker::Send + core::marker::Sync"
    ),
    "UpgradeAdmissionStage": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeAdmissionStage"
    ),
    "UpgradeLimitingResource": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeLimitingResource"
    ),
    "UpgradeMessageAccounting": (
        "pub trait http_access_runtime::UpgradeMessageAccounting: "
        "core::marker::Send + core::marker::Sync"
    ),
    "UpgradeResourceAdmission": (
        "pub trait http_access_runtime::UpgradeResourceAdmission: "
        "core::marker::Send + core::marker::Sync"
    ),
    "UpgradeResourceScope": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeResourceScope"
    ),
    "UpgradeResourceUnit": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeResourceUnit"
    ),
    "UpgradeFixedBufferProjection": (
        "pub struct http_access_runtime::UpgradeFixedBufferProjection"
    ),
    "UpgradeFixedBufferProjectionError": (
        "#[non_exhaustive] pub enum "
        "http_access_runtime::UpgradeFixedBufferProjectionError"
    ),
    "UpgradeCaptureFactory": (
        "pub trait http_access_runtime::UpgradeCaptureFactory: "
        "core::marker::Send + core::marker::Sync"
    ),
    "UpgradeCaptureAttempt": (
        "pub trait http_access_runtime::UpgradeCaptureAttempt: core::marker::Send"
    ),
    "UpgradeCaptureCompletion": (
        "pub enum http_access_runtime::UpgradeCaptureCompletion"
    ),
    "UpgradeCaptureMessage": "pub struct http_access_runtime::UpgradeCaptureMessage",
    "UpgradeCaptureDirection": "pub enum http_access_runtime::UpgradeCaptureDirection",
    "UpgradeAdmissionPlanError": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeAdmissionPlanError"
    ),
    "UpgradeRuntimeError": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeRuntimeError"
    ),
    "UpgradeTerminalCause": (
        "#[non_exhaustive] pub enum http_access_runtime::UpgradeTerminalCause"
    ),
}

EXPECTED_METHODS = {
    "UpgradeMessageDecision": set(),
    "UpgradeMessageBinding": {
        "pub const fn http_access_runtime::UpgradeMessageBinding::on_capacity(&self) -> http_access_runtime::CapacityAction",
        "pub const fn http_access_runtime::UpgradeMessageBinding::decision_budget(&self) -> core::time::Duration",
        "pub fn http_access_runtime::UpgradeMessageBinding::new(http_access_runtime::UpgradeMessageBindingInput) -> core::result::Result<Self, http_access_runtime::UpgradeMessageBindingError>",
        "pub const fn http_access_runtime::UpgradeMessageBinding::observe_synthetic(&self) -> bool",
        "pub const fn http_access_runtime::UpgradeMessageBinding::on_failure(&self) -> http_access_runtime::UpgradeMessageFailureAction",
        "pub const fn http_access_runtime::UpgradeMessageBinding::replacement(&self) -> core::option::Option<http_access_runtime::UpgradeMessageReplacementGrant>",
    },
    "UpgradeMessageBindingError": set(),
    "UpgradeMessageBindingInput": set(),
    "UpgradeMessageContent": set(),
    "UpgradeMessageContinuation": {
        "pub fn http_access_runtime::UpgradeMessageContinuation::new(http_access_runtime::UpgradeMessageContent, core::option::Option<alloc::boxed::Box<dyn http_access_runtime::PublicationFence>>) -> Self",
    },
    "UpgradeMessageDeliveryCompletion": {
        "pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::direction(self) -> http_access_runtime::UpgradeMessageDirection",
        "pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::final_revision(self) -> u64",
        "pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::outcome(self) -> http_access_runtime::UpgradeMessageDeliveryOutcome",
        "pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::publication_state(self) -> http_access_runtime::UpgradeMessagePublicationState",
        "pub const fn http_access_runtime::UpgradeMessageDeliveryCompletion::sequence(self) -> u64",
    },
    "UpgradeMessageDeliveryOutcome": set(),
    "UpgradeMessageDirection": set(),
    "UpgradeMessageDirectionProcessing": {
        "pub const fn http_access_runtime::UpgradeMessageDirectionProcessing::binding(&self) -> &http_access_runtime::UpgradeMessageBinding",
        "pub fn http_access_runtime::UpgradeMessageDirectionProcessing::new(http_access_runtime::UpgradeMessageBinding, alloc::sync::Arc<dyn http_access_runtime::UpgradeMessageHook>) -> Self",
    },
    "UpgradeMessageFailureAction": set(),
    "UpgradeMessageHook": {
        "pub fn http_access_runtime::UpgradeMessageHook::decision_timed_out(&self)",
        "pub fn http_access_runtime::UpgradeMessageHook::capacity_skipped(&self, http_access_runtime::UpgradeMessageDirection, u64, u64, http_access_runtime::UpgradeAdmissionDenial)",
        "pub fn http_access_runtime::UpgradeMessageHook::delivery_complete(&self, http_access_runtime::UpgradeMessageDeliveryCompletion)",
        "pub fn http_access_runtime::UpgradeMessageHook::process<'a>(&'a self, http_access_runtime::UpgradeMessageControl<'a>, http_access_runtime::UpgradeLogicalMessage<'a>) -> http_access_runtime::BoxFuture<'a, http_access_runtime::UpgradeMessageDecision>",
        "pub fn http_access_runtime::UpgradeMessageHook::source_complete(&self, http_access_runtime::UpgradeMessageSourceCompletion)",
        "pub fn http_access_runtime::UpgradeMessageHook::try_observe(&self, http_access_runtime::UpgradeLogicalMessage<'_>)",
        "pub fn http_access_runtime::UpgradeMessageHook::try_observe_effective(&self, http_access_runtime::UpgradeLogicalMessage<'_>) -> core::option::Option<alloc::boxed::Box<dyn http_access_runtime::PublicationFence>>",
    },
    "UpgradeMessageHookFailure": set(),
    "UpgradeMessageObservation": {
        "pub const fn http_access_runtime::UpgradeMessageObservation::direction(&self) -> http_access_runtime::UpgradeMessageDirection",
        "pub const fn http_access_runtime::UpgradeMessageObservation::generation(&self) -> http_access_types::identity::PolicyGeneration",
        "pub const fn http_access_runtime::UpgradeMessageObservation::limits(&self) -> http_access_runtime::UpgradeMessageLimits",
        "pub fn http_access_runtime::UpgradeMessageObservation::new(http_access_runtime::ReceiverProcessingEpochLease, http_access_runtime::UpgradeMessageLimits, http_access_runtime::UpgradeMessageDirection, http_access_runtime::UpgradeMessageObservationView, alloc::sync::Arc<dyn http_access_runtime::UpgradeMessageObserver>, alloc::sync::Arc<dyn http_access_runtime::PassiveObservationAdmission>) -> Self",
        "pub const fn http_access_runtime::UpgradeMessageObservation::view(&self) -> http_access_runtime::UpgradeMessageObservationView",
    },
    "UpgradeMessageObservationBindingError": set(),
    "UpgradeMessageObservationGap": {
        "pub const fn http_access_runtime::UpgradeMessageObservationGap::reason(self) -> http_access_runtime::UpgradeMessageObservationGapReason",
        "pub const fn http_access_runtime::UpgradeMessageObservationGap::sequence(self) -> core::option::Option<u64>",
        "pub const fn http_access_runtime::UpgradeMessageObservationGap::view(self) -> http_access_runtime::UpgradeMessageObservationView",
    },
    "UpgradeMessageObservationGapReason": set(),
    "UpgradeMessageObservationView": set(),
    "UpgradeMessageObservations": {
        "pub fn http_access_runtime::UpgradeMessageObservations::new(http_access_runtime::UpgradeMessageObservationsInput) -> core::result::Result<Self, http_access_runtime::UpgradeMessageObservationBindingError>",
    },
    "UpgradeMessageObservationsInput": set(),
    "UpgradeMessageObserver": {
        "pub fn http_access_runtime::UpgradeMessageObserver::observation_gap(&self, http_access_runtime::UpgradeMessageObservationGap)",
        "pub fn http_access_runtime::UpgradeMessageObserver::source_complete(&self, http_access_runtime::UpgradeMessageSourceCompletion)",
        "pub fn http_access_runtime::UpgradeMessageObserver::try_observe_effective(&self, http_access_runtime::UpgradeLogicalMessage<'_>) -> bool",
        "pub fn http_access_runtime::UpgradeMessageObserver::try_observe_source(&self, http_access_runtime::UpgradeLogicalMessage<'_>) -> bool",
        "pub fn http_access_runtime::UpgradeMessageObserver::try_view_complete(&self, http_access_runtime::UpgradeMessageDeliveryCompletion) -> bool",
    },
    "UpgradeMessageOrigin": set(),
    "UpgradeMessagePostPublication": set(),
    "UpgradeMessageReplacement": {
        "pub const fn http_access_runtime::UpgradeMessageReplacement::basis_revision(&self) -> u64",
        "pub fn http_access_runtime::UpgradeMessageReplacement::new(u64, http_access_runtime::ProcessingPayload) -> Self",
    },
    "UpgradeMessageReplacementGrant": {
        "pub const fn http_access_runtime::UpgradeMessageReplacementGrant::max_bytes(self) -> usize",
        "pub fn http_access_runtime::UpgradeMessageReplacementGrant::new(usize) -> core::result::Result<Self, http_access_runtime::UpgradeMessageBindingError>",
    },
    "UpgradeMessageLimits": {
        "pub const fn http_access_runtime::UpgradeMessageLimits::allow_permessage_deflate(self) -> bool",
        "pub const fn http_access_runtime::UpgradeMessageLimits::max_frame_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeMessageLimits::max_message_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeMessageLimits::max_synthetic_batch_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeMessageLimits::max_synthetic_message_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeMessageLimits::max_synthetic_messages(self) -> usize",
        "pub fn http_access_runtime::UpgradeMessageLimits::new(usize, usize, usize, usize, usize, bool) -> core::result::Result<Self, http_access_runtime::RuntimeError>",
    },
    "UpgradeMessageProcessing": {
        "pub const fn http_access_runtime::UpgradeMessageProcessing::client_binding(&self) -> core::option::Option<&http_access_runtime::UpgradeMessageBinding>",
        "pub const fn http_access_runtime::UpgradeMessageProcessing::generation(&self) -> http_access_types::identity::PolicyGeneration",
        "pub const fn http_access_runtime::UpgradeMessageProcessing::limits(&self) -> http_access_runtime::UpgradeMessageLimits",
        "pub fn http_access_runtime::UpgradeMessageProcessing::new(http_access_runtime::ReceiverProcessingEpochLease, http_access_runtime::UpgradeMessageLimits, http_access_runtime::UpgradeMessageProcessingInput) -> core::result::Result<Self, http_access_runtime::UpgradeMessageBindingError>",
        "pub const fn http_access_runtime::UpgradeMessageProcessing::server_binding(&self) -> core::option::Option<&http_access_runtime::UpgradeMessageBinding>",
    },
    "UpgradeMessageProcessingInput": set(),
    "UpgradeMessagePublicationState": set(),
    "UpgradeMessageSourceCompletion": {
        "pub const fn http_access_runtime::UpgradeMessageSourceCompletion::direction(self) -> http_access_runtime::UpgradeMessageDirection",
        "pub const fn http_access_runtime::UpgradeMessageSourceCompletion::outcome(self) -> http_access_runtime::ForwardingSourceOutcome",
    },
    "UpgradeSyntheticAfter": set(),
    "UpgradeSyntheticMessage": {
        "pub fn http_access_runtime::UpgradeSyntheticMessage::binary(alloc::vec::Vec<u8>) -> Self",
        "pub const fn http_access_runtime::UpgradeSyntheticMessage::class(&self) -> http_access_redaction::contracts::PayloadClass",
        "pub fn http_access_runtime::UpgradeSyntheticMessage::payload(&self) -> &[u8]",
        "pub fn http_access_runtime::UpgradeSyntheticMessage::text(alloc::vec::Vec<u8>) -> core::result::Result<Self, http_access_runtime::RuntimeError>",
    },
    "UpgradeSyntheticMessages": {
        "pub const fn http_access_runtime::UpgradeSyntheticMessages::after(&self) -> http_access_runtime::UpgradeSyntheticAfter",
        "pub fn http_access_runtime::UpgradeSyntheticMessages::messages(&self) -> &[http_access_runtime::UpgradeSyntheticMessage]",
        "pub fn http_access_runtime::UpgradeSyntheticMessages::new(alloc::vec::Vec<http_access_runtime::UpgradeSyntheticMessage>, http_access_runtime::UpgradeSyntheticAfter) -> core::result::Result<Self, http_access_runtime::RuntimeError>",
    },
    "UpgradeRuntimeLimits": {
        "pub fn http_access_runtime::UpgradeRuntimeLimits::max_active_upgrades(self) -> usize",
        "pub fn http_access_runtime::UpgradeRuntimeLimits::max_fixed_upgrade_buffer_bytes(self) -> usize",
        "pub fn http_access_runtime::UpgradeRuntimeLimits::max_upgrade_lifetime(self) -> core::time::Duration",
        "pub fn http_access_runtime::UpgradeRuntimeLimits::new(usize, usize, usize, core::time::Duration) -> Self",
        "pub fn http_access_runtime::UpgradeRuntimeLimits::relay_buffer_bytes(self) -> usize",
    },
    "UpgradeRuntime": {
        "pub fn http_access_runtime::UpgradeRuntime::activate(http_access_runtime::UpgradeRuntimeLimits) -> core::result::Result<alloc::sync::Arc<Self>, http_access_runtime::UpgradeRuntimeError>",
        "pub fn http_access_runtime::UpgradeRuntime::begin_shutdown(&self, core::option::Option<std::time::Instant>)",
        "pub fn http_access_runtime::UpgradeRuntime::limits(&self) -> http_access_runtime::UpgradeRuntimeLimits",
        "pub async fn http_access_runtime::UpgradeRuntime::shutdown_and_wait(&self, core::option::Option<std::time::Instant>)",
    },
    "UpgradeAdmissionPlan": {
        "pub fn http_access_runtime::UpgradeAdmissionPlan::new(&http_access_types::plan::ForwardingPlan, core::option::Option<http_access_redaction::engine::RedactionProfile>, core::option::Option<http_access_runtime::UpgradeMessageProcessing>, core::option::Option<http_access_runtime::UpgradeMessageObservations>, alloc::sync::Arc<dyn http_access_runtime::UpgradeResourceAdmission>, alloc::sync::Arc<dyn http_access_runtime::UpgradeAdmissionObserver>) -> core::result::Result<Self, http_access_runtime::UpgradeAdmissionPlanError>",
    },
    "UpgradeAdmissionDenial": {
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::allocator_unavailable(http_access_runtime::UpgradeAdmissionStage, usize) -> Self",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::configured_limit(self) -> core::option::Option<usize>",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::current_usage(self) -> core::option::Option<usize>",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::new(http_access_runtime::UpgradeAdmissionStage, http_access_runtime::UpgradeLimitingResource, http_access_runtime::UpgradeResourceScope, usize, usize, usize, http_access_runtime::UpgradeResourceUnit) -> Self",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::requested(self) -> usize",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::resource(self) -> http_access_runtime::UpgradeLimitingResource",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::scope(self) -> http_access_runtime::UpgradeResourceScope",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::stage(self) -> http_access_runtime::UpgradeAdmissionStage",
        "pub const fn http_access_runtime::UpgradeAdmissionDenial::unit(self) -> http_access_runtime::UpgradeResourceUnit",
    },
    "UpgradeAdmissionObserver": {
        "pub fn http_access_runtime::UpgradeAdmissionObserver::admission_denied(&self, http_access_runtime::UpgradeAdmissionDenial)",
    },
    "UpgradeAdmissionStage": set(),
    "UpgradeLimitingResource": set(),
    "UpgradeMessageAccounting": {
        "pub fn http_access_runtime::UpgradeMessageAccounting::release(&self, usize)",
        "pub fn http_access_runtime::UpgradeMessageAccounting::try_charge(&self, usize) -> core::result::Result<(), http_access_runtime::UpgradeAdmissionDenial>",
    },
    "UpgradeResourceAdmission": {
        "pub fn http_access_runtime::UpgradeResourceAdmission::try_acquire_upgrade(&self) -> core::result::Result<alloc::boxed::Box<dyn core::marker::Send>, http_access_runtime::UpgradeAdmissionDenial>",
        "pub fn http_access_runtime::UpgradeResourceAdmission::try_begin_protected_message(&self) -> core::result::Result<alloc::boxed::Box<dyn http_access_runtime::UpgradeMessageAccounting>, http_access_runtime::UpgradeAdmissionDenial>",
    },
    "UpgradeResourceScope": set(),
    "UpgradeResourceUnit": set(),
    "UpgradeFixedBufferProjection": {
        "pub const fn http_access_runtime::UpgradeFixedBufferProjection::codec_workspace_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeFixedBufferProjection::control_buffer_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeFixedBufferProjection::matcher_scratch_bytes(self) -> usize",
        "pub fn http_access_runtime::UpgradeFixedBufferProjection::new(usize, core::option::Option<&http_access_redaction::engine::RedactionProfile>, core::option::Option<http_access_runtime::UpgradeMessageLimits>, core::option::Option<http_access_runtime::UpgradeMessageLimits>) -> core::result::Result<Self, http_access_runtime::UpgradeFixedBufferProjectionError>",
        "pub fn http_access_runtime::UpgradeFixedBufferProjection::new_projected(usize, core::option::Option<(http_access_redaction::contracts::RedactionLimits, http_access_redaction::contracts::RedactionProjection)>, core::option::Option<http_access_runtime::UpgradeMessageLimits>, core::option::Option<http_access_runtime::UpgradeMessageLimits>) -> core::result::Result<Self, http_access_runtime::UpgradeFixedBufferProjectionError>",
        "pub const fn http_access_runtime::UpgradeFixedBufferProjection::relay_buffer_bytes(self) -> usize",
        "pub const fn http_access_runtime::UpgradeFixedBufferProjection::total_bytes(self) -> usize",
    },
    "UpgradeFixedBufferProjectionError": set(),
    "UpgradeCaptureFactory": {
        "pub fn http_access_runtime::UpgradeCaptureFactory::try_begin(&self, http_access_runtime::UpgradeCaptureMessage) -> core::option::Option<alloc::boxed::Box<dyn http_access_runtime::UpgradeCaptureAttempt>>",
    },
    "UpgradeCaptureAttempt": {
        "pub fn http_access_runtime::UpgradeCaptureAttempt::finish(alloc::boxed::Box<Self>, http_access_runtime::UpgradeCaptureCompletion)",
        "pub fn http_access_runtime::UpgradeCaptureAttempt::omit_body(&mut self)",
        "pub fn http_access_runtime::UpgradeCaptureAttempt::try_begin_frame(&mut self, usize) -> bool",
        "pub fn http_access_runtime::UpgradeCaptureAttempt::try_push_fragment(&mut self, &[u8]) -> bool",
    },
    "UpgradeCaptureCompletion": set(),
    "UpgradeCaptureMessage": {
        "pub const fn http_access_runtime::UpgradeCaptureMessage::class(self) -> http_access_redaction::contracts::PayloadClass",
        "pub const fn http_access_runtime::UpgradeCaptureMessage::compressed(self) -> bool",
        "pub const fn http_access_runtime::UpgradeCaptureMessage::direction(self) -> http_access_runtime::UpgradeCaptureDirection",
        "pub const fn http_access_runtime::UpgradeCaptureMessage::deflate_context_takeover(self) -> bool",
        "pub const fn http_access_runtime::UpgradeCaptureMessage::deflate_window_bits(self) -> core::option::Option<u8>",
        "pub const fn http_access_runtime::UpgradeCaptureMessage::sequence(self) -> u64",
    },
    "UpgradeCaptureDirection": set(),
    "UpgradeAdmissionPlanError": set(),
    "UpgradeRuntimeError": set(),
    "UpgradeTerminalCause": set(),
}

EXPECTED_VARIANTS = {
    "UpgradeMessageDecision": {
        "Continue",
        "Deny",
        "Error",
        "Synthesize",
    },
    "UpgradeMessageBindingError": {
        "InvalidReplacementBound",
        "InvalidServerBinding",
        "MessagesNotDroppable",
        "NoDirectionBindings",
        "ZeroDecisionBudget",
    },
    "UpgradeMessageDeliveryOutcome": {
        "Delivered",
        "Failed",
    },
    "UpgradeMessageContent": {
        "Replace",
        "Retain",
    },
    "UpgradeMessageDirection": {
        "ClientToUpstream",
        "UpstreamToClient",
    },
    "UpgradeMessagePublicationState": {
        "NotPublished",
        "PublicationStarted",
    },
    "UpgradeMessageFailureAction": {
        "Continue",
        "Deny",
        "Error",
    },
    "UpgradeMessageHookFailure": {
        "PublicationCapacity",
        "ScreeningCapacity",
        "AtCapacity",
        "Failed",
        "Unavailable",
    },
    "UpgradeMessageObservationBindingError": {
        "DirectionMismatch",
        "NoDirectionBindings",
        "ViewMismatch",
    },
    "UpgradeMessageObservationGapReason": {
        "Allocation",
        "AtCapacity",
        "InvalidMessage",
        "Oversize",
        "UnsupportedCoding",
    },
    "UpgradeMessageObservationView": {
        "Effective",
        "Source",
    },
    "UpgradeMessageOrigin": {
        "Peer",
        "Proxy",
    },
    "UpgradeMessagePostPublication": {
        "Close",
        "DropMessage",
        "Synthesize",
    },
    "UpgradeSyntheticAfter": {
        "Close",
        "KeepOpen",
    },
    "UpgradeAdmissionStage": {
        "ProtectedWebSocketMessage",
        "Upgrade",
    },
    "UpgradeLimitingResource": {
        "ActiveUpgrades",
        "Allocator",
        "FixedUpgradeBufferBytes",
        "ProtectedWebSocketMessageBytes",
        "ProtectedWebSocketMessages",
    },
    "UpgradeResourceScope": {
        "Global",
        "QuotaSubject",
    },
    "UpgradeResourceUnit": {
        "Bytes",
        "Messages",
        "Upgrades",
    },
    "UpgradeFixedBufferProjectionError": {
        "Overflow",
    },
    "UpgradeCaptureCompletion": {
        "Complete",
        "Incomplete",
    },
    "UpgradeCaptureDirection": {
        "ClientToUpstream",
        "UpstreamToClient",
    },
    "UpgradeAdmissionPlanError": {
        "FixedProjectionOverflow",
        "MessageObservationMismatch",
        "MessageProcessingMismatch",
        "OpaqueWireRedaction",
        "RedactionMismatch",
        "UpgradeDenied",
        "ZeroIdleTimeout",
    },
    "UpgradeRuntimeError": {
        "BaselineCapacityOverflow",
        "InsufficientBaselineCapacity",
        "LifetimeOverflow",
        "RelayCapacityOverflow",
        "RuntimeUnavailable",
        "ZeroActiveUpgrades",
        "ZeroBufferBytes",
        "ZeroLifetime",
        "ZeroRelayBufferBytes",
    },
    "UpgradeTerminalCause": {
        "Cancelled",
        "DownstreamWriteFailed",
        "IdleTimeout",
        "LifetimeExpired",
        "PeerClosed",
        "RelayError",
        "SetupFailed",
        "Shutdown",
    },
}

EXPECTED_VARIANT_SUFFIXES = {
    ("UpgradeMessageHookFailure", "PublicationCapacity"): "(http_access_runtime::BodyStorageChargeError)",
    ("UpgradeMessageHookFailure", "ScreeningCapacity"): "(http_access_runtime::BodyStorageChargeError)",
    ("UpgradeMessageDecision", "Continue"): (
        "(http_access_runtime::UpgradeMessageContinuation)"
    ),
    ("UpgradeMessageDecision", "Error"): (
        "(http_access_runtime::UpgradeMessageHookFailure)"
    ),
    ("UpgradeMessageDecision", "Synthesize"): (
        "(http_access_runtime::UpgradeSyntheticMessages)"
    ),
    ("UpgradeMessageContent", "Replace"): (
        "(http_access_runtime::UpgradeMessageReplacement)"
    ),
    ("UpgradeMessagePostPublication", "Synthesize"): (
        "(http_access_runtime::UpgradeSyntheticMessages)"
    ),
}
EXPECTED_METHOD_COUNT = sum(len(methods) for methods in EXPECTED_METHODS.values())

DECLARATION_RE = re.compile(
    r"^(?:#\[[^]]+\]\s+)*pub\s+(struct|trait|enum|type)\s+"
    r"http_access_runtime::([A-Za-z_][A-Za-z0-9_]*)(?=$|\s|\(|:(?!:))"
)
METHOD_RE = re.compile(
    r"^pub\s+(?:(?:async|const|unsafe)\s+)*fn\s+"
    r"http_access_runtime::([A-Za-z_][A-Za-z0-9_]*)::"
)
VARIANT_RE = re.compile(
    r"^pub\s+http_access_runtime::([A-Za-z_][A-Za-z0-9_]*)::"
    r"([A-Za-z_][A-Za-z0-9_]*)(.*)$"
)
FORBIDDEN_TYPE_RE = re.compile(
    r"(?:Upgrade[A-Za-z0-9_]*(?:Transport|Handshake|Coordinator|Relay|Registry|"
    r"Reservation|Allocator|Arena|Raw|Io|Stream|Wire)|"
    r"(?:Transport|Handshake|Coordinator|Relay|Registry|Reservation|Allocator|Arena|"
    r"Raw|Io|Stream|Wire)[A-Za-z0-9_]*Upgrade|"
    r"WebSocket[A-Za-z0-9_]*(?:Transport|Handshake|Coordinator|Relay|Registry|"
    r"Reservation|Allocator|Arena|Raw|Io|Stream|Wire)|"
    r"(?:Transport|Handshake|Coordinator|Relay|Registry|Reservation|Allocator|Arena|"
    r"Raw|Io|Stream|Wire)[A-Za-z0-9_]*WebSocket)"
)
FORBIDDEN_DETAIL_RE = re.compile(
    r"(?:\b(?:tokio|hyper|rustls)(?:::|\b)|"
    r"(?:^|[^A-Za-z0-9_])http::|"
    r"\b(?:TcpStream|UnixStream|RawFd|OwnedFd|BorrowedFd|RawTransport|"
    r"RawStream|RawIo|Upgraded)\b|"
    r"\b(?:raw_transport|raw_stream|raw_io|into_inner|into_stream|"
    r"into_transport|as_raw)\b)",
    re.IGNORECASE,
)
VERSIONED_RE = re.compile(
    r"Upgrade[A-Za-z0-9_]*(?:V[0-9]+|Version[0-9]+)\b",
    re.IGNORECASE,
)


def package_section(lines: list[str]) -> list[str]:
    header = f"[{PACKAGE}]"
    try:
        start = lines.index(header) + 1
    except ValueError:
        raise ValueError(f"missing [{PACKAGE}] section") from None

    end = len(lines)
    for index in range(start, len(lines)):
        if lines[index].startswith("[") and lines[index].endswith("]"):
            end = index
            break
    return lines[start:end]


def is_owned_name(name: str) -> bool:
    return name.startswith("Upgrade") or FORBIDDEN_TYPE_RE.search(name) is not None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    baseline = Path(os.environ.get("UPGRADE_API_BASELINE", root / "public-api.txt"))
    try:
        section = package_section(baseline.read_text(encoding="utf-8").splitlines())
    except (OSError, UnicodeError, ValueError) as error:
        print(f"C05 upgrade public API check failed: {error}", file=sys.stderr)
        return 1

    declarations: dict[str, list[tuple[str, str]]] = {
        name: [] for name in TYPE_KINDS
    }
    methods: dict[str, set[str]] = {name: set() for name in TYPE_KINDS}
    variants: dict[str, set[str]] = {name: set() for name in EXPECTED_VARIANTS}
    owned_lines: list[str] = []
    failures: list[str] = []
    active: tuple[str, str] | None = None

    for line in section:
        declaration = DECLARATION_RE.match(line)
        if declaration:
            kind, name = declaration.groups()
            active = None
            if is_owned_name(name):
                owned_lines.append(line)
                if name not in TYPE_KINDS:
                    failures.append(f"unexpected upgrade runtime type: {name}")
                else:
                    declarations[name].append((kind, line))
                    active = ("trait" if kind == "trait" else "declaration", name)
            continue

        inherent = re.fullmatch(
            r"impl http_access_runtime::([A-Za-z_][A-Za-z0-9_]*)", line
        )
        if inherent:
            name = inherent.group(1)
            active = None
            if name in TYPE_KINDS:
                owned_lines.append(line)
                active = ("inherent", name)
            continue

        if line.startswith("impl ") or line.startswith("impl<"):
            active = None
            direct_target = re.search(
                r"\sfor\s+http_access_runtime::([A-Za-z_][A-Za-z0-9_]*)"
                r"(?:\s+where\b|$)",
                line,
            )
            if direct_target and direct_target.group(1) in TYPE_KINDS:
                name = direct_target.group(1)
                owned_lines.append(line)
                if name in CLONE_FORBIDDEN and re.match(
                    r"impl core::clone::Clone for ", line
                ):
                    failures.append(f"Clone API is forbidden for {name}")
                if re.match(
                    r"impl (?:core::ops::Deref(?:Mut)?|"
                    r"core::convert::As(?:Ref|Mut)<|"
                    r"core::borrow::Borrow(?:Mut)?<)",
                    line,
                ):
                    failures.append(f"raw extraction trait is forbidden for {name}: {line}")
            continue

        method = METHOD_RE.match(line)
        if (
            method
            and active
            and active[0] in {"trait", "inherent"}
            and method.group(1) == active[1]
        ):
            methods[active[1]].add(line)
            owned_lines.append(line)
            continue

        variant = VARIANT_RE.match(line)
        if variant and variant.group(1) in variants:
            name, variant_name, suffix = variant.groups()
            owned_lines.append(line)
            expected_suffix = EXPECTED_VARIANT_SUFFIXES.get((name, variant_name), "")
            if suffix != expected_suffix:
                failures.append(
                    f"unexpected upgrade public enum variant shape: {line}"
                )
            variants[name].add(variant_name)

    for line in section:
        if VERSIONED_RE.search(line):
            failures.append(f"versioned upgrade API name is forbidden: {line}")

    for name, expected_kind in TYPE_KINDS.items():
        found = declarations[name]
        if len(found) != 1:
            failures.append(
                f"expected exactly one public {expected_kind} declaration for {name}; "
                f"found {len(found)}"
            )
        elif found[0][0] != expected_kind:
            failures.append(f"{name} must be a public {expected_kind}, not {found[0][0]}")
        elif found[0][1] != EXPECTED_DECLARATIONS[name]:
            failures.append(
                f"unexpected {name} declaration: {found[0][1]}"
            )

        for signature in sorted(EXPECTED_METHODS[name] - methods[name]):
            failures.append(f"missing required {name} API: {signature}")
        for signature in sorted(methods[name] - EXPECTED_METHODS[name]):
            failures.append(f"unexpected {name} API: {signature}")

    found_operational = {
        name for name in OPERATIONAL_TYPES if len(declarations[name]) == 1
    }
    if len(found_operational) != len(OPERATIONAL_TYPES):
        failures.append(
            f"expected exactly {len(OPERATIONAL_TYPES)} operational upgrade surface types; "
            f"found {len(found_operational)}"
        )

    for name, expected in EXPECTED_VARIANTS.items():
        for variant in sorted(expected - variants[name]):
            failures.append(f"missing required {name} variant: {variant}")
        for variant in sorted(variants[name] - expected):
            failures.append(f"unexpected {name} variant: {variant}")

    for line in owned_lines:
        forbidden = FORBIDDEN_DETAIL_RE.search(line)
        if forbidden:
            failures.append(
                "upgrade API exposes forbidden concrete detail "
                f"{forbidden.group(0)!r}: {line}"
            )

    if failures:
        for failure in dict.fromkeys(failures):
            print(f"C05 upgrade public API violation: {failure}", file=sys.stderr)
        return 1

    print(
        "C05 upgrade public API boundary passed "
        f"({len(OPERATIONAL_TYPES)} operational types, "
        f"{len(SANITIZED_ERRORS)} sanitized errors, "
        f"{EXPECTED_METHOD_COUNT} exact methods)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
