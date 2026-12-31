//! Product-neutral bounded, representation-scoped redaction.
//!
//! Products prepare strict neutral specifications, resolve their own external
//! literal sources into anonymous slots during candidate activation, and run
//! compiled profiles with caller-owned charged buffer contexts. This crate
//! does not read environment variables, parse product configuration, own
//! protocol codecs, or format capture artifacts.
//!
//! # Representation scoping
//!
//! Every profile is compiled for exactly one [`ProfileRepresentation`], and a
//! compiled plan ([`NativeRedactionSet`]) maps each [`RepresentationClass`]
//! to at most one such profile. A class without a mapping receives no native
//! pass, and that absence is visible in the plan; a JSON or text profile can
//! never be selected for protobuf or binary WebSocket bytes.
//!
//! - JSON profiles run the bounded string-leaf walker: the payload is parsed
//!   under explicit depth, node-count, and byte bounds; literal,
//!   external-literal, and expression rules run only on decoded string
//!   values, never on structural bytes or keys; replacements are re-escaped
//!   as string content; every byte outside a changed string value is
//!   preserved verbatim, and a changed value is re-serialized with a fixed
//!   canonical escaping; malformed JSON is a typed
//!   [`RedactionError::MalformedJson`] and is never treated as text.
//! - Text profiles run the whole-payload literal and expression engine.
//! - Protobuf and binary WebSocket profiles accept only authored byte
//!   literals whose length equals the replacement and apply them as in-place
//!   fixed-length substitution; expressions, external literals, and any
//!   length-changing literal are compile-rejected.
//! - Opaque binary profiles accept length-changing byte-literal rules only
//!   when their contract declares length changes safe.
//!
//! Every matcher is evaluated against the original logical content. Merged
//! literal matches have priority, followed by expressions in authored order;
//! later matches lose when original-source intervals overlap. Replacement
//! bytes are never presented to another matcher in the same operation. Callers
//! choose the single native-redaction boundary and must not reapply a profile
//! to content produced by a trusted replacement authority.

mod contracts;
mod engine;
mod json;
mod literal;
mod prepare;
mod set;

pub use contracts::{
    ActivationError, BufferFailure, ExternalLiteralBinding, ExternalLiteralSlot, JsonBounds,
    JsonFault, MAX_AUTHORED_INPUT_BYTES_PER_SNAPSHOT, MAX_AUTHORED_LITERAL_BYTES,
    MAX_AUTHORED_LITERAL_BYTES_PER_PROFILE, MAX_AUTHORED_LITERALS_PER_PROFILE,
    MAX_EXPRESSION_BYTES_PER_PROFILE, MAX_EXPRESSIONS_PER_PROFILE, MAX_EXTERNAL_LITERAL_BYTES,
    MAX_EXTERNAL_LITERAL_BYTES_PER_PROFILE, MAX_EXTERNAL_LITERAL_BYTES_PER_SNAPSHOT,
    MAX_EXTERNAL_SLOTS_PER_PROFILE, MAX_EXTERNAL_SLOTS_PER_SNAPSHOT, MAX_JSON_DEPTH,
    MAX_JSON_NODES, MAX_MATCHER_BYTES_PER_PROFILE, MAX_MATCHER_BYTES_PER_SNAPSHOT,
    MAX_MATCHER_SCRATCH_BYTES, MAX_PREPARATION_BYTES_PER_SNAPSHOT, MAX_PROFILES,
    MAX_REPLACEMENT_BYTES, MAX_RULES_PER_PROFILE, PayloadClass, PayloadKind, PrepareError,
    PrepareErrorKind, ProfileRepresentation, RedactionBody, RedactionBufferContext, RedactionError,
    RedactionExactBytes, RedactionLimits, RedactionMatcherScratch, RedactionMetrics,
    RedactionOutcome, RedactionOutput, RedactionProfileSpec, RedactionProjection,
    RedactionRuleSpec, RedactionSnapshotSpec, ReferenceError, RepresentationClass, RulePayloads,
    SecretLiteral, SecretLiteralError, UnsupportedWebSocketExtensions,
};
pub use engine::{RedactionProfile, RedactionSnapshot};
pub use prepare::PreparedRedactionSnapshot;
pub use set::{NativeRedactionSet, NativeRedactionSetError};

#[cfg(test)]
mod tests;
