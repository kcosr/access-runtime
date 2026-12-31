// Hand-maintained TypeScript declarations mirroring the strict semantic
// processor protocol v2 DTOs in crates/access-processor-protocol.
//
// These types describe the JSON metadata shapes only. Every object is closed
// (unknown keys are invalid), optional fields are absent rather than null,
// and the fields typed `T | null` are the only nullable fields. Grammars that
// TypeScript cannot express (identifier and code byte grammars, revision-token
// hex, JSON-safe integer bounds, list ceilings of 256) are documented on the
// aliases and enforced by every conforming decoder.

/** 1-128 printable non-space ASCII bytes. */
export type Identifier = string;
/** `[a-z][a-z0-9_]*`, at most 64 bytes. */
export type Code = string;
/** 32 lowercase hex digits (a random 128-bit value). */
export type RevisionToken = string;
/** Unsigned integer at most 2^53 - 1. */
export type SafeInteger = number;
/** Unsigned integer in 1 ..= 2^53 - 1. */
export type PositiveSafeInteger = number;
/** `[name, value]` with a lowercase token name (<= 256 bytes) and a value of printable ASCII or horizontal tabs (<= 16 KiB). */
export type Header = [string, string];

export const PROCESSING_PROTOCOL_VERSION: 2;
export type ProcessingProtocolVersion = 2;

export type Operation = "content.process" | "traffic.observe";
export type SessionClass = "active" | "observe";

export type Event =
  | "access.request.context"
  | "http.request.unit"
  | "http.request.head"
  | "http.request.body_chunk"
  | "http.request.trailers"
  | "http.request.source_complete"
  | "http.request.view_complete"
  | "http.response.unit"
  | "http.response.head"
  | "http.response.body_chunk"
  | "http.response.trailers"
  | "http.response.source_complete"
  | "http.response.view_complete"
  | "stream.message.client"
  | "stream.message.server"
  | "stream.source_complete.client"
  | "stream.source_complete.server"
  | "stream.view_complete.client"
  | "stream.view_complete.server"
  | "exchange.delivery_complete";

export type Stage =
  | "connect_request"
  | "ordinary_http"
  | "held_stream_head"
  | "established_stream"
  | "response_head_uncommitted";

export type Flow = "continue" | "allow_terminal" | "deny" | "synthesize";
export type Representation = "canonical_identity" | "preserved_content_coded" | "logical_message";
export type SyntheticKind = "http.response" | "stream.server_messages";
export type OutputType = "bearer" | "basic_component" | "custom_header" | "opaque";
export type CoverageRequirement = "required" | "optional" | "forbidden" | "when_supported";
export type ObservationView =
  | "normalized_downstream"
  | "effective_upstream"
  | "provider_source"
  | "redacted_upstream"
  | "effective_downstream";

export type Feature =
  | "cancellation"
  | "graceful_shutdown"
  | "whole_unit_replacement"
  | "terminal_allow"
  | "typed_outputs"
  | "operation_finalization"
  | "metadata_only_unit"
  | "best_effort_observation"
  | "durable_acknowledgement"
  | "metadata_only_observation"
  | "synthetic_observation"
  | "scoped_applicability"
  | "audit_enforcement";

export interface ReplacementGrant {
  target: "content";
  representation: "canonical_identity" | "logical_message";
  max_bytes: PositiveSafeInteger;
}

export interface OutputGrant {
  slot: Identifier;
  type: OutputType;
  sensitive: boolean;
  max_bytes: PositiveSafeInteger;
}

export type FinalizationGrant = "none" | { required: { max_durable_section_ms: PositiveSafeInteger } };

export interface AllowedEffects {
  flows: Flow[];
  replacement?: ReplacementGrant;
  /** Absent means no synthesis authority. */
  synthetic?: SyntheticKind[];
  /** Absent means no output slots. */
  outputs?: OutputGrant[];
  /** Absent means `none`. */
  finalization?: FinalizationGrant;
  coverage: CoverageRequirement;
  /** Absent means false. */
  metadata_only_unit?: boolean;
}

export type Enforcement = "enforce" | "audit";

export interface ActiveBinding {
  /** Defaults to enforce. Audit requires explicit receiver support. */
  enforcement?: Enforcement;
  id: Identifier;
  operation: "content.process";
  events: Event[];
  stages: Stage[];
  profile_selection: ActiveProfileSelection;
  selected_headers: string[];
  allowed: AllowedEffects;
}

export interface ObserveBinding {
  id: Identifier;
  operation: "traffic.observe";
  events: Event[];
  stages: Stage[];
  payload_profile?: Identifier;
  selected_headers: string[];
  /** Required when any bound event is a view event; forbidden for lifecycle-only bindings. */
  view?: ObservationView;
  delivery: "best_effort";
  metadata_only: boolean;
  include_synthetic: boolean;
  acknowledgement: "processed" | "durable";
  limits: { events: PositiveSafeInteger; bytes: PositiveSafeInteger };
}

export type Binding = ActiveBinding | ObserveBinding;

export interface SessionIdentity {
  family_id: Identifier;
  physical_id: Identifier;
  class: SessionClass;
}

export interface CallerIdentity {
  instance_id: Identifier;
  processor_configuration_id: Identifier;
  processor_instance_generation: Identifier;
}

export interface SessionLimits {
  /** 1 ..= 65536. */
  metadata_bytes: number;
  /** 1 ..= 256. */
  attachment_count: number;
  /** 1 ..= 4294967295: the framing header declares the attachment region in 32 bits. */
  attachment_bytes_each: number;
  /** 1 ..= 4294967295, at least `attachment_bytes_each`. */
  attachment_bytes_total: number;
  in_flight: PositiveSafeInteger;
  finalize_in_flight: SafeInteger;
  in_flight_bytes: PositiveSafeInteger;
}

export interface Hello {
  type: "hello";
  processing_protocol_versions: number[];
  session: SessionIdentity;
  caller: CallerIdentity;
  limits: SessionLimits;
  /** Exactly the union derived from the binding grants, in canonical order. */
  required_features: Feature[];
  bindings: Binding[];
  applicability_scopes: ApplicabilityScopeBinding[];
}

export interface HelloAck {
  type: "hello_ack";
  processing_protocol_version: ProcessingProtocolVersion;
  session_family_id: Identifier;
  physical_session_id: Identifier;
  receiver_instance_id: Identifier;
  accepted_bindings: Identifier[];
  accepted_scope_contracts: AcceptedScopeContract[];
  /** Each limit may only be lower than offered. */
  limits: SessionLimits;
  /** Exact echo of `required_features`. */
  accepted_required_features: Feature[];
}

export type Origin = "downstream" | "upstream" | "proxy";
export type PrincipalKind = "user" | "service_account" | "system";

export type Identity =
  | { state: "disabled" }
  | { state: "anonymous" }
  | {
      state: "authenticated";
      principal: { authority: string; id: string; kind: PrincipalKind };
      groups: Array<{ authority: string; id: string }>;
    };

export interface Peer {
  ip: string;
  port: number;
}

export interface Destination {
  scheme: "http" | "https" | "ws" | "wss";
  host: string;
  port: number;
  url: string;
}

export interface Revision {
  unit_id: Identifier;
  number: SafeInteger;
  revision_token: RevisionToken;
}

export interface Provenance {
  origin: Origin;
  last_producer: Identifier;
  parent_revision?: SafeInteger;
  applied_native_profiles?: Identifier[];
}

export type Completeness = "complete" | "truncated" | "omitted";
export type HttpVersion = "1.0" | "1.1" | "2" | "3";
export type HttpDirection = "request" | "response";
export type StreamDirection = "client" | "server";
export type FramingProfile = "websocket" | "connect" | "grpc" | "sse" | "length_delimited";
export type MessageType = "text" | "binary";
export type EnvelopeKind = "data" | "end_stream";
export type PublicationState = "head_uncommitted" | "message_uncommitted" | "published";
export type SourceOutcome = "complete" | "truncated" | "transport_failure" | "policy_cancelled";
export type ObservationIntegrity = "complete" | "gap";
export type ViewOutcome = "published" | "not_published";
export type DeliveryOutcome = "delivered" | "downstream_cancelled" | "delivery_failed";

export interface ContentDescriptor {
  /** Absent with `complete` means an empty entity or a metadata-only delivery. */
  attachment?: Identifier;
  media_type?: string;
  representation: Representation;
  completeness: Completeness;
  /** Absent means identity. */
  content_codings?: string[];
  payload_profile?: Identifier;
}

export interface RepresentationFacts {
  representation: Representation;
  media_type?: string;
  content_codings?: string[];
}

export interface Framing {
  profile: FramingProfile;
  profile_version: number;
  message_encoding: string;
  compressed_on_wire: boolean;
}

export interface AccessContextPayload {
  kind: "access_context";
  method: string;
  url: string;
  http_version: HttpVersion;
  headers: Header[];
  upgrade?: { protocol: string };
  body_availability: "omitted";
}

export interface HttpRequestPayload {
  kind: "http_request";
  method: string;
  url: string;
  http_version: HttpVersion;
  headers: Header[];
  trailers: Header[];
  content: ContentDescriptor;
}

export interface HttpResponsePayload {
  kind: "http_response";
  status: number;
  http_version: HttpVersion;
  headers: Header[];
  trailers: Header[];
  content: ContentDescriptor;
  /** Active response effects are legal only while the complete finite response head is unpublished. */
  publication_state: "head_uncommitted";
}

export interface HttpHeadPayload {
  kind: "http_head";
  direction: HttpDirection;
  /** Request only. */
  method?: string;
  /** Request only. */
  url?: string;
  /** Response only. */
  status?: number;
  http_version: HttpVersion;
  headers: Header[];
  representation: RepresentationFacts;
}

export interface HttpBodyChunkPayload {
  kind: "http_body_chunk";
  direction: HttpDirection;
  attachment: Identifier;
  representation: Representation;
}

export type TrailerProjection =
  | { projection: "selected"; headers: Header[] }
  | { projection: "omitted"; count: SafeInteger };

export interface HttpTrailersPayload {
  kind: "http_trailers";
  direction: HttpDirection;
  trailers: TrailerProjection;
}

export interface SourceCompletePayload {
  kind: "source_complete";
  direction: HttpDirection;
  source_outcome: SourceOutcome;
  observation_integrity: ObservationIntegrity;
  last_sequence: SafeInteger | null;
  dropped_count: SafeInteger;
}

export interface ViewCompletePayload {
  kind: "view_complete";
  direction: HttpDirection;
  view_outcome: ViewOutcome;
  observation_integrity: ObservationIntegrity;
  last_sequence: SafeInteger | null;
  final_revision: Revision;
}

export type ClientStreamFraming = Framing & {
  profile: Exclude<FramingProfile, "sse">;
};

export type ServerSseFraming = Framing & { profile: "sse" };
export type ServerMessageFraming = Framing & {
  profile: Exclude<FramingProfile, "sse">;
};

export type LogicalMessagePayload = {
  kind: "logical_message";
  envelope_kind: EnvelopeKind;
  /** Required for `websocket`, forbidden otherwise. */
  message_type?: MessageType;
  /** Required for `data`; optional terminal body for `end_stream`. */
  content?: ContentDescriptor;
  /** Required for `end_stream`; forbidden for `data`. */
  end_stream?: { trailers: Header[]; error?: { code: string } };
  /** Active server-message invocations require `message_uncommitted`; published units are observation-only. */
  publication_state: PublicationState;
} & (
  | { direction: "client"; framing: ClientStreamFraming }
  | { direction: "server"; framing: Framing }
);

export interface StreamSourceCompletePayload {
  kind: "stream_source_complete";
  direction: StreamDirection;
  source_outcome: SourceOutcome;
  observation_integrity: ObservationIntegrity;
  last_sequence: SafeInteger | null;
  dropped_count: SafeInteger;
}

export type StreamViewOutcome =
  | "delivered"
  | "published"
  | "not_published"
  | "delivery_failed";

export type StreamViewCompletePayload = {
  kind: "stream_view_complete";
  source_sequence: SafeInteger;
  observation_integrity: ObservationIntegrity;
  last_sequence: SafeInteger | null;
  final_revision: Revision;
} & (
  | {
      direction: "client";
      framing: ClientStreamFraming;
      view_outcome: "published" | "not_published" | "delivery_failed";
    }
  | {
      direction: "server";
      framing: ServerSseFraming;
      view_outcome: "published" | "not_published";
    }
  | {
      direction: "server";
      framing: ServerMessageFraming;
      view_outcome: "delivered" | "not_published" | "delivery_failed";
    }
);

export interface DeliveryCompletePayload {
  kind: "delivery_complete";
  delivery_outcome: DeliveryOutcome;
  final_provenance: Provenance;
}

export type Payload =
  | AccessContextPayload
  | HttpRequestPayload
  | HttpResponsePayload
  | HttpHeadPayload
  | HttpBodyChunkPayload
  | HttpTrailersPayload
  | SourceCompletePayload
  | ViewCompletePayload
  | LogicalMessagePayload
  | StreamSourceCompletePayload
  | StreamViewCompletePayload
  | DeliveryCompletePayload;

export type AttachmentKind = "content" | "sensitive_output" | "synthetic";

export interface AttachmentDescriptor {
  id: Identifier;
  kind: AttachmentKind;
  length: SafeInteger;
}

export interface Invocation {
  applicability?: ApplicabilityContext;
  connection_context?: ConnectionContext;
  type: "invoke";
  processing_protocol_version: ProcessingProtocolVersion;
  binding_id: Identifier;
  operation: Operation;
  event_id: Identifier;
  operation_id: Identifier;
  /** Active: required. Observe: forbidden. */
  chain_execution_id?: Identifier;
  /** Active only; requires `chain_execution_id`. */
  parent_chain_execution_id?: Identifier;
  exchange_id: Identifier;
  /** Active: required. Observe: forbidden. */
  step_id?: Identifier;
  event: Event;
  stage: Stage;
  origin: Origin;
  /** Observe: required for source-view and source-completion events. Exchange delivery:
   * latest accepted response attempt, independent of final provenance; required
   * for an upstream final response, optional for a local final response. */
  source_attempt_id?: Identifier;
  /** Observe: required for projection-view events; forbidden otherwise. */
  observation_stream_id?: Identifier;
  /** Active: stream messages only. Observe: every event except `exchange.delivery_complete`. */
  sequence?: SafeInteger;
  policy_generation: SafeInteger;
  rule_id: Identifier;
  identity: Identity;
  /** Required nullable: `[a-z][a-z0-9_-]{0,63}` or null. */
  execution_context: string | null;
  source: Peer;
  destination: Destination;
  /** Active: required. Observe: optional. */
  remaining_budget_ms?: PositiveSafeInteger;
  /** Active content units and projection-view observations. */
  current_revision?: Revision;
  provenance: Provenance;
  /** Observe view events only. */
  view?: ObservationView;
  /** Metadata-only observation linkage; never the observation's own operation id. */
  related_active_operation_id?: Identifier;
  payload: Payload;
  /** Active: required narrowing of the session binding. Observe: forbidden. */
  allowed?: AllowedEffects;
  attachments: AttachmentDescriptor[];
}

export type CoverageStatus = "complete" | "partial" | "opaque" | "malformed" | "unsupported";

export interface Coverage {
  status: CoverageStatus;
  profile?: Identifier;
}

export interface Replacement {
  target: "content";
  attachment: Identifier;
  representation: "canonical_identity" | "logical_message";
}

export interface OutputValue {
  slot: Identifier;
  attachment: Identifier;
}

export interface SyntheticHttpResponse {
  kind: "http.response";
  status: number;
  headers: Header[];
  body?: Identifier;
  connection: "keep_alive" | "close";
}

export interface SyntheticServerMessages {
  kind: "stream.server_messages";
  profile: FramingProfile;
  messages: Array<{ attachment: Identifier; message_type?: MessageType }>;
  after: "keep_open" | "close";
}

export type Synthetic = SyntheticHttpResponse | SyntheticServerMessages;

interface ResultBase {
  type: "result";
  processing_protocol_version: ProcessingProtocolVersion;
  event_id: Identifier;
  operation_id: Identifier;
}

export interface EffectsResult extends ResultBase {
  applicability?: ApplicabilityDecision;
  outcome: "effects";
  /** Required whenever the invocation carried content. */
  basis_revision?: Revision;
  flow: Flow;
  replacement?: Replacement;
  outputs?: OutputValue[];
  /** Required exactly when the invocation requires finalization. */
  prepared?: boolean;
  coverage?: Coverage;
  reason_code?: Code;
  /** Exactly one for `synthesize`; forbidden otherwise. */
  synthetic?: Synthetic;
  attachments: AttachmentDescriptor[];
}

export interface FailureResult extends ResultBase {
  outcome: "failure";
  basis_revision?: Revision;
  error: { code: Code; retryable: boolean };
  attachments: [];
}

export interface ProcessedResult extends ResultBase {
  outcome: "processed";
  reason_code: Code | null;
  attachments: [];
}

export interface RejectedRetryableResult extends ResultBase {
  outcome: "rejected_retryable";
  error: { code: Code; retry_after_ms?: SafeInteger };
  attachments: [];
}

export interface RejectedPermanentResult extends ResultBase {
  outcome: "rejected_permanent";
  error: { code: Code };
  attachments: [];
}

export type ActiveResult = EffectsResult | FailureResult;
export type ObservationResult = ProcessedResult | RejectedRetryableResult | RejectedPermanentResult;
export type Result = ActiveResult | ObservationResult;

export type AbortReason =
  | "later_processor_denied"
  | "synthesized"
  | "dispatch_not_published"
  | "invalid_result"
  | "coverage_rejected"
  | "cancelled"
  | "deadline"
  | "durable_timeout"
  | "disconnected"
  | "no_result";

export type Finalize =
  | {
      type: "finalize";
      processing_protocol_version: ProcessingProtocolVersion;
      operation_id: Identifier;
      action: "commit";
      unit_id: Identifier;
      final_revision: SafeInteger;
      final_revision_token: RevisionToken;
      forwarding_outcome: "publication_started" | "partial_transfer_failure";
    }
  | {
      type: "finalize";
      processing_protocol_version: ProcessingProtocolVersion;
      operation_id: Identifier;
      action: "abort";
      reason_code: AbortReason;
    };

export type FinalizeState =
  | "committed"
  | "aborted"
  | "already_committed"
  | "already_aborted"
  | "not_prepared"
  | "expired"
  | "unknown_operation"
  | "conflict";

export interface FinalizeAck {
  type: "finalize_ack";
  processing_protocol_version: ProcessingProtocolVersion;
  operation_id: Identifier;
  action: "commit" | "abort";
  state: FinalizeState;
}

export type CancelReason = "caller_cancelled" | "deadline" | "chain_terminated" | "generation_retired" | "shutdown";

export interface Cancel {
  type: "cancel";
  processing_protocol_version: ProcessingProtocolVersion;
  reason_code: CancelReason;
}

export interface Shutdown {
  type: "shutdown";
  processing_protocol_version: ProcessingProtocolVersion;
  mode: "drain" | "cancel";
  remaining_budget_ms: PositiveSafeInteger;
  reason: Code;
}

export interface OperationCounts {
  completed: SafeInteger;
  cancelled: SafeInteger;
  pending: SafeInteger;
}

export interface ShutdownAck {
  type: "shutdown_ack";
  processing_protocol_version: ProcessingProtocolVersion;
  operations: OperationCounts;
  finalizations: OperationCounts;
}

export type ProtocolErrorCode =
  | "invalid_metadata"
  | "unsupported_version"
  | "invalid_attachment"
  | "frame_too_large"
  | "invalid_correlation"
  | "unknown_binding"
  | "capability_elevation"
  | "result_mismatch"
  | "stale_revision"
  | "invalid_result"
  | "invalid_finalization"
  | "invalid_handshake"
  | "other";

export interface ProtocolError {
  type: "protocol_error";
  processing_protocol_version: ProcessingProtocolVersion;
  code: ProtocolErrorCode;
  fatal: boolean;
}

export type Message =
  | Hello
  | HelloAck
  | Invocation
  | Result
  | Finalize
  | FinalizeAck
  | Cancel
  | Shutdown
  | ShutdownAck
  | ProtocolError;

/** Fixed error classes; the `expected_error` vocabulary of the golden corpus. */
export type ErrorClass =
  | "metadata_too_large"
  | "invalid_json"
  | "duplicate_key"
  | "unknown_field"
  | "missing_field"
  | "unknown_discriminant"
  | "invalid_value"
  | "wrong_message_type"
  | "unsupported_version"
  | "invalid_identifier"
  | "invalid_code"
  | "invalid_header"
  | "invalid_checked_value"
  | "limit_exceeded"
  | "duplicate_entry"
  | "invalid_limits"
  | "invalid_binding"
  | "feature_mismatch"
  | "invalid_negotiation"
  | "limit_not_covered"
  | "contract_mismatch"
  | "invalid_invocation"
  | "payload_event_mismatch"
  | "invalid_stage"
  | "invalid_view"
  | "unknown_binding"
  | "capability_elevation"
  | "invalid_attachment"
  | "attachment_length_mismatch"
  | "attachment_limit_exceeded"
  | "invalid_result"
  | "identity_mismatch"
  | "stale_revision"
  | "wrong_result_class"
  | "invalid_prepared"
  | "invalid_coverage"
  | "invalid_synthetic"
  | "invalid_text"
  | "invalid_finalization"
  | "encoding_failed";

/** Shape of one file under `vectors/<message>/`. */
export interface Vector {
  message: Message["type"];
  name: string;
  description: string;
  expected: "valid" | "invalid";
  expected_error?: ErrorClass;
  /** Exactly one of `metadata` and `metadata_text` is present. */
  metadata?: Message;
  /** Raw metadata text for syntax-level cases (duplicate keys, malformed JSON). */
  metadata_text?: string;
  /** Hex-encoded raw attachment region that the descriptors must consume exactly. */
  attachments_hex?: string;
  context?: {
    hello?: Hello;
    hello_ack?: HelloAck;
    invocation?: Invocation;
    finalize?: Finalize;
    activated?: { hello: Hello; hello_ack: HelloAck };
  };
}


export type ActiveProfileSelection =
  | { kind: "unprofiled" }
  | { kind: "exact"; profile: Identifier }
  | { kind: "receiver_scope"; scope_binding_id: Identifier };
export type UnknownPolicy = "deny" | "continue";
export type ApplicabilityUnitKind = "http_request" | "http_response" | "stream_message" | "stream_head";
export interface ApplicabilityContext {
  scope_binding_id: Identifier;
  receiver_policy_generation: Identifier;
  unit_kind: ApplicabilityUnitKind;
}
export interface ConnectionContext {
  method: string;
  destination: Destination;
  headers: Header[];
}
export type ApplicabilityDecision =
  | { kind: "supported"; profile: Identifier }
  | { kind: "outside_scope"; reason: Code }
  | { kind: "needs_content"; reason: Code }
  | { kind: "unknown"; reason: Code; action: UnknownPolicy };
export interface ScopeTransportGrant {
  event: Event;
  representation: Representation;
  framing?: FramingProfile;
  message_type?: MessageType;
  message_coding?: string;
  max_input_bytes: PositiveSafeInteger;
  max_output_bytes: PositiveSafeInteger;
}
export interface ScopeParserContract extends ScopeTransportGrant {
  profile: Identifier;
  required_headers: string[];
}
export interface ApplicabilityScopeBinding {
  id: Identifier;
  receiver_scope: Identifier;
  context_binding_id: Identifier;
  content_binding_ids: Identifier[];
  transport: ScopeTransportGrant[];
}
export interface AcceptedScopeContract {
  scope_binding_id: Identifier;
  receiver_policy_generation: Identifier;
  unknown: UnknownPolicy;
  parsers: ScopeParserContract[];
  classification_max_bytes: PositiveSafeInteger;
}
