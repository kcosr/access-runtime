use std::fmt;
use std::sync::Arc;

use http_access_types::{RedactionRef, SnapshotIdentity};
use regex_automata::dfa::regex::Regex as DfaRegex;
use zeroize::Zeroizing;

use crate::contracts::{
    ActivationError, BufferFailure, ExternalLiteralBinding, JsonBounds,
    MAX_EXTERNAL_LITERAL_BYTES_PER_SNAPSHOT, MAX_MATCHER_BYTES_PER_PROFILE,
    MAX_MATCHER_BYTES_PER_SNAPSHOT, PayloadClass, PayloadKind, ProfileRepresentation,
    RedactionBody, RedactionBufferContext, RedactionError, RedactionExactBytes, RedactionLimits,
    RedactionMetrics, RedactionOutcome, RedactionOutput, ReferenceError, SecretLiteral,
};
use crate::json::{self, JsonSink};
use crate::literal::{Interval, LiteralMatcher, PatternRefs, PendingIntervals};
use crate::prepare::{PreparedProfile, PreparedRedactionSnapshot};

/// One activated neutral redaction snapshot bound to an exact runtime identity.
pub struct RedactionSnapshot {
    identity: SnapshotIdentity,
    version: u64,
    profiles: Box<[RedactionProfile]>,
    metrics: RedactionMetrics,
}

impl fmt::Debug for RedactionSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedactionSnapshot")
            .field("profile_count", &self.profiles.len())
            .field("version", &self.version)
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

impl RedactionSnapshot {
    /// Resolves exact external slots and compiles literal matchers once.
    ///
    /// The identity and version must be the same values used to construct
    /// executable [`RedactionRef`] values for the generation. Bound external
    /// # Errors
    ///
    /// Returns a closed [`ActivationError`] for cancellation, invalid slot
    /// bindings, invalid version, matcher bounds, or allocation failure.
    pub fn activate(
        identity: SnapshotIdentity,
        version: u64,
        prepared: PreparedRedactionSnapshot,
        bindings: Vec<ExternalLiteralBinding>,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<Self, ActivationError> {
        if version == 0 {
            return Err(ActivationError::InvalidVersion);
        }
        if bindings.len() > prepared.slots.len() {
            return Err(ActivationError::InvalidSlot);
        }
        let mut values = Vec::new();
        values
            .try_reserve_exact(prepared.slots.len())
            .map_err(|_| ActivationError::AllocationFailed)?;
        if values.capacity() != prepared.slots.len() {
            return Err(ActivationError::AllocationFailed);
        }
        values.resize_with(prepared.slots.len(), || None);
        for binding in bindings {
            let Some(index) = prepared
                .slots
                .iter()
                .position(|slot| slot.same_slot(&binding.slot))
            else {
                return Err(ActivationError::InvalidSlot);
            };
            if values[index].is_some() {
                return Err(ActivationError::InvalidSlot);
            }
            values[index] = Some(binding.literal);
        }
        if let Some(slot) = values.iter().position(Option::is_none) {
            return Err(ActivationError::MissingSlot { slot });
        }
        validate_external_literals(&prepared.profiles, &values)?;

        let mut profiles = Vec::new();
        profiles
            .try_reserve_exact(prepared.profiles.len())
            .map_err(|_| ActivationError::AllocationFailed)?;
        if profiles.capacity() != prepared.profiles.len() {
            return Err(ActivationError::AllocationFailed);
        }
        let mut snapshot_literal_resident = 0usize;
        let mut snapshot_scratch = 0usize;
        let snapshot_expression_bytes = prepared.expression_bytes;
        for (profile_index, profile) in prepared.profiles.into_iter().enumerate() {
            if is_cancelled() {
                return Err(ActivationError::Cancelled);
            }
            let profile_expression_bytes = profile.expression_bytes;
            let compiled = compile_profile(
                &identity,
                version,
                profile,
                &values,
                profile_index,
                (snapshot_literal_resident, snapshot_expression_bytes),
                &mut is_cancelled,
            )?;
            let profile_literal_resident = compiled
                .metrics()
                .compiled_matcher_resident_bytes()
                .checked_sub(profile_expression_bytes)
                .ok_or(ActivationError::MatcherLimit {
                    profile: profile_index,
                })?;
            snapshot_literal_resident = snapshot_literal_resident
                .checked_add(profile_literal_resident)
                .filter(|bytes| {
                    snapshot_expression_bytes
                        .checked_add(*bytes)
                        .is_some_and(|total| total <= MAX_MATCHER_BYTES_PER_SNAPSHOT)
                })
                .ok_or(ActivationError::MatcherLimit {
                    profile: profile_index,
                })?;
            snapshot_scratch = snapshot_scratch.max(compiled.metrics().matcher_scratch_bytes());
            profiles.push(compiled);
        }
        drop(values);
        let snapshot_resident = snapshot_expression_bytes
            .checked_add(snapshot_literal_resident)
            .ok_or(ActivationError::MatcherLimit { profile: 0 })?;
        let selects_original_matches = profiles
            .iter()
            .any(|profile| profile.metrics().match_selection_bytes(1) != 0);
        Ok(Self {
            identity,
            version,
            profiles: profiles.into_boxed_slice(),
            metrics: RedactionMetrics::new(
                snapshot_scratch,
                snapshot_resident,
                selects_original_matches,
            ),
        })
    }

    /// Binds an exact snapshot-owned reference to a cloneable compiled profile.
    ///
    /// # Errors
    ///
    /// Rejects a foreign identity, mismatched version, or missing profile ID.
    pub fn profile(&self, reference: &RedactionRef) -> Result<RedactionProfile, ReferenceError> {
        if !reference.belongs_to(&self.identity) {
            return Err(ReferenceError::ForeignSnapshot);
        }
        if reference.version() != self.version {
            return Err(ReferenceError::VersionMismatch);
        }
        self.profiles
            .iter()
            .find(|profile| profile.reference().id() == reference.id())
            .cloned()
            .ok_or(ReferenceError::MissingProfile)
    }

    /// Returns exact aggregate matcher accounting.
    #[must_use]
    pub const fn metrics(&self) -> RedactionMetrics {
        self.metrics
    }
}

struct CompiledProfile {
    reference: RedactionRef,
    representation: ProfileRepresentation,
    replacement: Zeroizing<Box<[u8]>>,
    limits: RedactionLimits,
    literals: LiteralMatcher,
    expressions: Vec<DfaRegex>,
    metrics: RedactionMetrics,
}

/// A cloneable, exact snapshot-bound compiled profile.
///
/// Every profile is compiled for exactly one [`ProfileRepresentation`] and is
/// applied according to it: JSON through the bounded string-leaf walker, text
/// as one whole payload, protobuf and binary WebSocket messages by in-place
/// fixed-length substitution, and opaque binary by whole-payload byte-literal
/// replacement. Match decisions are derived only from original input bytes.
#[derive(Clone)]
pub struct RedactionProfile(Arc<CompiledProfile>);

impl fmt::Debug for RedactionProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedactionProfile")
            .field("reference", self.reference())
            .field("representation", &self.representation())
            .field("metrics", &self.metrics())
            .finish_non_exhaustive()
    }
}

impl RedactionProfile {
    /// Returns the exact neutral reference bound to this profile.
    #[must_use]
    pub fn reference(&self) -> &RedactionRef {
        &self.0.reference
    }
    /// Returns the representation contract this profile was compiled for.
    #[must_use]
    pub fn representation(&self) -> ProfileRepresentation {
        self.0.representation
    }
    /// Returns checked protocol limits.
    #[must_use]
    pub fn limits(&self) -> RedactionLimits {
        self.0.limits
    }
    /// Returns exact matcher accounting.
    #[must_use]
    pub fn metrics(&self) -> RedactionMetrics {
        self.0.metrics
    }
    /// Tests whether two handles retain the same compiled profile.
    #[must_use]
    pub fn same_profile(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Checks an encoded HTTP body before decoding.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionError::PayloadTooLarge`] above the profile limit.
    pub fn validate_encoded_http_body(&self, bytes: usize) -> Result<(), RedactionError> {
        check_size(
            bytes,
            self.0.limits.max_body_bytes(),
            PayloadKind::EncodedHttpBody,
        )
    }
    /// Checks one encoded WebSocket frame.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionError::PayloadTooLarge`] above the profile limit.
    pub fn validate_websocket_frame(&self, bytes: usize) -> Result<(), RedactionError> {
        check_size(
            bytes,
            self.0.limits.max_frame_bytes(),
            PayloadKind::WebSocketFrame,
        )
    }
    /// Checks one encoded WebSocket message.
    ///
    /// # Errors
    ///
    /// Returns [`RedactionError::PayloadTooLarge`] above the profile limit.
    pub fn validate_encoded_websocket_message(&self, bytes: usize) -> Result<(), RedactionError> {
        check_size(
            bytes,
            self.0.limits.max_message_bytes(),
            PayloadKind::WebSocketMessage,
        )
    }

    /// Redacts one complete decoded HTTP body under caller-owned accounting.
    ///
    /// The body is applied according to the profile representation. A text
    /// body that is not valid UTF-8 fails with [`RedactionError::InvalidText`]
    /// and a JSON body the bounded walker rejects fails with
    /// [`RedactionError::MalformedJson`]; neither is silently treated as
    /// another class. A binary WebSocket profile cannot be applied to an HTTP
    /// body.
    ///
    /// # Errors
    ///
    /// Returns a closed payload, representation, text, JSON, scratch, or
    /// caller-buffer failure.
    pub fn redact_http_body<C: RedactionBufferContext>(
        &self,
        context: &C,
        body: C::Body,
    ) -> Result<RedactionOutcome<C::Body>, RedactionError> {
        context.validate_body(&body)?;
        if matches!(
            self.0.representation,
            ProfileRepresentation::BinaryWebSocket
        ) {
            return Err(RedactionError::RepresentationMismatch);
        }
        check_size(
            body.len(),
            self.0.limits.max_decoded_body_bytes(),
            PayloadKind::DecodedHttpBody,
        )?;
        self.redact(
            context,
            body,
            self.0.limits.max_decoded_body_bytes(),
            PayloadKind::DecodedHttpBody,
        )
    }

    /// Redacts one complete decoded WebSocket message under caller accounting.
    ///
    /// `class` is the wire message type. A text message accepts only JSON and
    /// text profiles; a binary message accepts only binary WebSocket and
    /// opaque binary profiles. Any other pairing fails with
    /// [`RedactionError::RepresentationMismatch`] before any byte is read.
    ///
    /// # Errors
    ///
    /// Returns a closed payload, representation, text, JSON, scratch, or
    /// caller-buffer failure.
    pub fn redact_websocket_message<C: RedactionBufferContext>(
        &self,
        context: &C,
        body: C::Body,
        class: PayloadClass,
    ) -> Result<RedactionOutcome<C::Body>, RedactionError> {
        context.validate_body(&body)?;
        let compatible = match class {
            PayloadClass::Text => matches!(
                self.0.representation,
                ProfileRepresentation::Json(_) | ProfileRepresentation::Text
            ),
            PayloadClass::Binary => matches!(
                self.0.representation,
                ProfileRepresentation::BinaryWebSocket | ProfileRepresentation::OpaqueBinary { .. }
            ),
        };
        if !compatible {
            return Err(RedactionError::RepresentationMismatch);
        }
        check_size(
            body.len(),
            self.0.limits.max_message_bytes(),
            PayloadKind::WebSocketMessage,
        )?;
        self.redact(
            context,
            body,
            self.0.limits.max_message_bytes(),
            PayloadKind::WebSocketMessage,
        )
    }

    fn redact<C: RedactionBufferContext>(
        &self,
        context: &C,
        body: C::Body,
        limit: usize,
        kind: PayloadKind,
    ) -> Result<RedactionOutcome<C::Body>, RedactionError> {
        match self.0.representation {
            ProfileRepresentation::Json(bounds) => {
                self.redact_json(context, body, bounds, limit, kind)
            }
            ProfileRepresentation::Text => {
                if !valid_utf8(&body)? {
                    return Err(RedactionError::InvalidText);
                }
                self.redact_text(context, body, limit, kind)
            }
            ProfileRepresentation::Protobuf | ProfileRepresentation::BinaryWebSocket => {
                self.redact_fixed_length(context, body)
            }
            ProfileRepresentation::OpaqueBinary {
                length_changes_safe,
            } => {
                if length_changes_safe {
                    let (body, replacements) = replace_literals(
                        context,
                        body,
                        &self.0.literals,
                        &self.0.replacement,
                        limit,
                        kind,
                    )?;
                    Ok(RedactionOutcome::new(
                        body,
                        replacements,
                        PayloadClass::Binary,
                    ))
                } else {
                    self.redact_fixed_length(context, body)
                }
            }
        }
    }

    fn redact_text<C: RedactionBufferContext>(
        &self,
        context: &C,
        body: C::Body,
        limit: usize,
        kind: PayloadKind,
    ) -> Result<RedactionOutcome<C::Body>, RedactionError> {
        if self.0.expressions.is_empty() {
            let (body, replacements) = replace_literals(
                context,
                body,
                &self.0.literals,
                &self.0.replacement,
                limit,
                kind,
            )?;
            return Ok(RedactionOutcome::new(
                body,
                replacements,
                PayloadClass::Text,
            ));
        }
        let original = copy_to_exact(context, &body)?;
        let mut pending = if self.0.literals.horizon() == 0 {
            None
        } else {
            let charge = context.charge_scratch(self.0.literals.scratch_bytes())?;
            Some(PendingIntervals::new(self.0.literals.horizon(), charge)?)
        };
        let selected = redact_original_slice(
            context,
            pending.as_mut(),
            &self.0,
            original.as_bytes(),
            limit,
            kind,
        )?;
        drop(pending);
        drop(original);
        let Some((output, replacements)) = selected else {
            return Ok(RedactionOutcome::new(body, 0, PayloadClass::Text));
        };
        drop(body);
        Ok(RedactionOutcome::new(
            exact_to_body(context, output)?,
            replacements,
            PayloadClass::Text,
        ))
    }

    fn redact_fixed_length<C: RedactionBufferContext>(
        &self,
        context: &C,
        body: C::Body,
    ) -> Result<RedactionOutcome<C::Body>, RedactionError> {
        let replacement: &[u8] = &self.0.replacement;
        let mut output = copy_to_exact(context, &body)?;
        let mut count = 0usize;
        self.0.literals.for_each_match(&body, |interval| {
            if interval.end - interval.start != replacement.len() {
                return Err(RedactionError::OutputTooLarge);
            }
            output.as_mut_bytes()[interval.start..interval.end].copy_from_slice(replacement);
            count = count.checked_add(1).ok_or(RedactionError::OutputTooLarge)?;
            Ok(())
        })?;
        if count == 0 {
            drop(output);
            return Ok(RedactionOutcome::new(body, 0, PayloadClass::Binary));
        }
        drop(body);
        let body = exact_to_body(context, output)?;
        Ok(RedactionOutcome::new(body, count, PayloadClass::Binary))
    }

    fn redact_json<C: RedactionBufferContext>(
        &self,
        context: &C,
        body: C::Body,
        bounds: JsonBounds,
        limit: usize,
        kind: PayloadKind,
    ) -> Result<RedactionOutcome<C::Body>, RedactionError> {
        let input = copy_to_exact(context, &body)?;
        let mut stack = json::stack_for(bounds)?;
        let mut survey = Survey {
            max_leaf: 0,
            leaves: 0,
        };
        json::walk(input.as_bytes(), bounds, &mut stack, &mut survey)?;
        if survey.leaves == 0 {
            drop(input);
            return Ok(RedactionOutcome::new(body, 0, PayloadClass::Text));
        }
        let mut scratch = context.allocate_exact_bytes(survey.max_leaf)?;
        let mut pending = if self.0.literals.horizon() == 0 {
            None
        } else {
            let charge = context.charge_scratch(self.0.literals.scratch_bytes())?;
            Some(PendingIntervals::new(self.0.literals.horizon(), charge)?)
        };
        let mut leaves = LeafRedactor {
            profile: &self.0,
            context,
            pending: &mut pending,
            scratch: &mut scratch,
            limit,
            kind,
        };
        let mut measure = Measure {
            leaves: &mut leaves,
            output_len: 0,
            replacements: 0,
        };
        json::walk(input.as_bytes(), bounds, &mut stack, &mut measure)?;
        let (output_len, replacements) = (measure.output_len, measure.replacements);
        if replacements == 0 {
            drop(pending);
            drop(scratch);
            drop(input);
            return Ok(RedactionOutcome::new(body, 0, PayloadClass::Text));
        }
        if output_len > limit {
            return Err(RedactionError::PayloadTooLarge {
                payload: kind,
                limit,
            });
        }
        let mut output = context.reserve_output(output_len)?;
        let mut emit = Emit {
            leaves: &mut leaves,
            output: &mut output,
        };
        json::walk(input.as_bytes(), bounds, &mut stack, &mut emit)?;
        drop(pending);
        drop(scratch);
        drop(input);
        drop(body);
        let body = output.finish()?;
        Ok(RedactionOutcome::new(
            body,
            replacements,
            PayloadClass::Text,
        ))
    }
}

struct Survey {
    max_leaf: usize,
    leaves: usize,
}

impl JsonSink for Survey {
    fn verbatim(&mut self, _: &[u8]) -> Result<(), RedactionError> {
        Ok(())
    }
    fn string_value(&mut self, content: &[u8]) -> Result<(), RedactionError> {
        self.max_leaf = self.max_leaf.max(content.len());
        self.leaves = self
            .leaves
            .checked_add(1)
            .ok_or(RedactionError::OutputTooLarge)?;
        Ok(())
    }
}

/// Applies the profile's text engine to one decoded JSON string leaf.
struct LeafRedactor<'a, C: RedactionBufferContext> {
    profile: &'a CompiledProfile,
    context: &'a C,
    pending: &'a mut Option<PendingIntervals<C::ScratchCharge>>,
    scratch: &'a mut C::ExactBytes,
    limit: usize,
    kind: PayloadKind,
}

impl<C: RedactionBufferContext> LeafRedactor<'_, C> {
    /// Returns the redacted decoded content and replacement count, or `None`
    /// when no rule matched.
    fn process(
        &mut self,
        content: &[u8],
    ) -> Result<Option<(C::ExactBytes, usize)>, RedactionError> {
        let decoded_len = json::decode_string(content, self.scratch.as_mut_bytes());
        let decoded = &self.scratch.as_bytes()[..decoded_len];
        redact_original_slice(
            self.context,
            self.pending.as_mut(),
            self.profile,
            decoded,
            self.limit,
            self.kind,
        )
    }
}

struct Measure<'a, 'b, C: RedactionBufferContext> {
    leaves: &'a mut LeafRedactor<'b, C>,
    output_len: usize,
    replacements: usize,
}

impl<C: RedactionBufferContext> Measure<'_, '_, C> {
    fn add(&mut self, bytes: usize) -> Result<(), RedactionError> {
        self.output_len = self
            .output_len
            .checked_add(bytes)
            .ok_or(RedactionError::OutputTooLarge)?;
        Ok(())
    }
}

impl<C: RedactionBufferContext> JsonSink for Measure<'_, '_, C> {
    fn verbatim(&mut self, bytes: &[u8]) -> Result<(), RedactionError> {
        self.add(bytes.len())
    }
    fn string_value(&mut self, content: &[u8]) -> Result<(), RedactionError> {
        self.add(2)?;
        match self.leaves.process(content)? {
            None => self.add(content.len()),
            Some((output, count)) => {
                self.replacements = self
                    .replacements
                    .checked_add(count)
                    .ok_or(RedactionError::OutputTooLarge)?;
                let escaped =
                    json::escaped_len(output.as_bytes()).ok_or(RedactionError::OutputTooLarge)?;
                self.add(escaped)
            }
        }
    }
}

struct Emit<'a, 'b, C: RedactionBufferContext> {
    leaves: &'a mut LeafRedactor<'b, C>,
    output: &'a mut C::Output,
}

impl<C: RedactionBufferContext> JsonSink for Emit<'_, '_, C> {
    fn verbatim(&mut self, bytes: &[u8]) -> Result<(), RedactionError> {
        self.output.try_extend(bytes)?;
        Ok(())
    }
    fn string_value(&mut self, content: &[u8]) -> Result<(), RedactionError> {
        self.output.try_extend(b"\"")?;
        match self.leaves.process(content)? {
            None => self.output.try_extend(content)?,
            Some((output, _)) => {
                json::write_escaped(output.as_bytes(), |bytes| {
                    self.output.try_extend(bytes)?;
                    Ok(())
                })?;
            }
        }
        self.output.try_extend(b"\"")?;
        Ok(())
    }
}

fn validate_external_literals(
    profiles: &[PreparedProfile],
    values: &[Option<SecretLiteral>],
) -> Result<(), ActivationError> {
    let mut snapshot_total = 0usize;
    for (profile_index, profile) in profiles.iter().enumerate() {
        let mut profile_total = 0usize;
        for rule in &profile.rules {
            for slot in &rule.external_slots {
                let literal = values[*slot].as_ref().expect("all slots checked");
                let length = literal.as_bytes().len();
                if length > profile.limits.max_external_literal_bytes() {
                    return Err(ActivationError::ExternalLiteralLimit {
                        profile: profile_index,
                    });
                }
                profile_total = profile_total
                    .checked_add(length)
                    .filter(|total| *total <= profile.limits.max_external_literal_total_bytes())
                    .ok_or(ActivationError::ExternalLiteralLimit {
                        profile: profile_index,
                    })?;
                snapshot_total = snapshot_total
                    .checked_add(length)
                    .filter(|total| *total <= MAX_EXTERNAL_LITERAL_BYTES_PER_SNAPSHOT)
                    .ok_or(ActivationError::ExternalLiteralLimit {
                        profile: profile_index,
                    })?;
            }
        }
    }
    Ok(())
}

fn compile_profile(
    identity: &SnapshotIdentity,
    version: u64,
    profile: PreparedProfile,
    values: &[Option<SecretLiteral>],
    profile_index: usize,
    snapshot_matcher_bytes: (usize, usize),
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<RedactionProfile, ActivationError> {
    let (snapshot_resident, snapshot_expression_bytes) = snapshot_matcher_bytes;
    let initial = profile.expression_bytes;
    let remaining = MAX_MATCHER_BYTES_PER_PROFILE
        .checked_sub(initial)
        .and_then(|profile_remaining| {
            MAX_MATCHER_BYTES_PER_SNAPSHOT
                .checked_sub(snapshot_expression_bytes.checked_add(snapshot_resident)?)
                .map(|snapshot_remaining| profile_remaining.min(snapshot_remaining))
        })
        .ok_or(ActivationError::MatcherLimit {
            profile: profile_index,
        })?;
    let class = profile.representation.payload_class();
    let patterns = patterns_for(&profile, values, class)?;
    let (literals, literal_bytes) = LiteralMatcher::build(patterns, profile_index, remaining)?;
    if is_cancelled() {
        return Err(ActivationError::Cancelled);
    }
    let resident = initial
        .checked_add(literal_bytes)
        .filter(|bytes| *bytes <= MAX_MATCHER_BYTES_PER_PROFILE)
        .ok_or(ActivationError::MatcherLimit {
            profile: profile_index,
        })?;
    let scratch = literals.scratch_bytes();
    let mut expressions = Vec::new();
    for rule in profile.rules {
        if rule.applies_to(class) {
            expressions.extend(rule.expressions);
        }
    }
    let reference = RedactionRef::new(identity.clone(), profile.id, version)
        .map_err(|_| ActivationError::InvalidVersion)?;
    let selects_original_matches = !expressions.is_empty();
    Ok(RedactionProfile(Arc::new(CompiledProfile {
        reference,
        representation: profile.representation,
        replacement: profile.replacement,
        limits: profile.limits,
        literals,
        expressions,
        metrics: RedactionMetrics::new(scratch, resident, selects_original_matches),
    })))
}

fn patterns_for<'a>(
    profile: &'a PreparedProfile,
    values: &'a [Option<SecretLiteral>],
    class: PayloadClass,
) -> Result<PatternRefs<'a>, ActivationError> {
    let count = profile
        .rules
        .iter()
        .filter(|rule| rule.applies_to(class))
        .map(|rule| rule.literals.len() + rule.external_slots.len())
        .try_fold(0usize, usize::checked_add)
        .ok_or(ActivationError::AllocationFailed)?;
    let mut patterns = Vec::new();
    patterns
        .try_reserve_exact(count)
        .map_err(|_| ActivationError::AllocationFailed)?;
    if patterns.capacity() != count {
        return Err(ActivationError::AllocationFailed);
    }
    for rule in profile.rules.iter().filter(|rule| rule.applies_to(class)) {
        for literal in &rule.literals {
            patterns.push(literal.as_ref());
        }
        for slot in &rule.external_slots {
            patterns.push(
                values[*slot]
                    .as_ref()
                    .expect("all slots checked")
                    .as_bytes(),
            );
        }
    }
    PatternRefs::new(patterns)
}

/// One contiguous borrowed slice presented as a segmented body.
struct SliceBody<'a>(&'a [u8]);

impl RedactionBody for SliceBody<'_> {
    type Segments<'a>
        = std::iter::Once<Result<&'a [u8], BufferFailure>>
    where
        Self: 'a;

    fn len(&self) -> usize {
        self.0.len()
    }

    fn segments(&self) -> Self::Segments<'_> {
        std::iter::once(Ok(self.0))
    }
}

struct CopyCursor<'a, B: RedactionBody + ?Sized + 'a> {
    segments: B::Segments<'a>,
    current: Option<&'a [u8]>,
    local: usize,
    position: usize,
}

impl<'a, B: RedactionBody + ?Sized + 'a> CopyCursor<'a, B> {
    fn new(body: &'a B) -> Self {
        Self {
            segments: body.segments(),
            current: None,
            local: 0,
            position: 0,
        }
    }

    fn copy_to<O: RedactionOutput>(
        &mut self,
        target: usize,
        output: &mut O,
    ) -> Result<(), RedactionError> {
        self.advance_to(target, |bytes| {
            output.try_extend(bytes)?;
            Ok(())
        })
    }

    fn skip_to(&mut self, target: usize) -> Result<(), RedactionError> {
        self.advance_to(target, |_| Ok(()))
    }

    fn advance_to(
        &mut self,
        target: usize,
        mut consume: impl FnMut(&[u8]) -> Result<(), RedactionError>,
    ) -> Result<(), RedactionError> {
        if target < self.position {
            return Err(RedactionError::OutputTooLarge);
        }
        while self.position < target {
            if self
                .current
                .is_none_or(|segment| self.local == segment.len())
            {
                self.current = None;
                self.local = 0;
                loop {
                    let segment = self
                        .segments
                        .next()
                        .ok_or(BufferFailure::ReservationMismatch)??;
                    if !segment.is_empty() {
                        self.current = Some(segment);
                        break;
                    }
                }
            }
            let segment = self.current.expect("non-empty segment loaded");
            let take = (target - self.position).min(segment.len() - self.local);
            consume(&segment[self.local..self.local + take])?;
            self.local += take;
            self.position += take;
        }
        Ok(())
    }
}

/// Whole-payload literal replacement over a segmented body.
fn replace_literals<C: RedactionBufferContext>(
    context: &C,
    input: C::Body,
    matcher: &LiteralMatcher,
    replacement: &[u8],
    limit: usize,
    kind: PayloadKind,
) -> Result<(C::Body, usize), RedactionError> {
    if matcher.horizon() == 0 {
        return Ok((input, 0));
    }
    let charge = context.charge_scratch(matcher.scratch_bytes())?;
    let mut pending = PendingIntervals::new(matcher.horizon(), charge)?;
    let mut removed = 0usize;
    let mut count = 0usize;
    for_merged(&mut pending, &input, matcher, |interval| {
        removed = removed
            .checked_add(interval.end - interval.start)
            .ok_or(RedactionError::OutputTooLarge)?;
        count = count.checked_add(1).ok_or(RedactionError::OutputTooLarge)?;
        Ok(())
    })?;
    let output_len =
        checked_output_len(input.len(), removed, count, replacement.len(), limit, kind)?;
    if count == 0 {
        return Ok((input, 0));
    }
    let mut output = context.reserve_output(output_len)?;
    let mut cursor = CopyCursor::new(&input);
    for_merged(&mut pending, &input, matcher, |interval| {
        cursor.copy_to(interval.start, &mut output)?;
        cursor.skip_to(interval.end)?;
        output.try_extend(replacement)?;
        Ok(())
    })?;
    cursor.copy_to(input.len(), &mut output)?;
    drop(cursor);
    drop(pending);
    let body = output.finish()?;
    drop(input);
    Ok((body, count))
}

/// Selects all matches from the original input and applies their common
/// replacement once. Literal intervals have first priority, followed by
/// expressions in authored order. A later candidate that overlaps any prior
/// original-source interval is ignored, and emitted replacement bytes are
/// never scanned.
fn redact_original_slice<C: RedactionBufferContext>(
    context: &C,
    pending: Option<&mut PendingIntervals<C::ScratchCharge>>,
    profile: &CompiledProfile,
    input: &[u8],
    limit: usize,
    kind: PayloadKind,
) -> Result<Option<(C::ExactBytes, usize)>, RedactionError> {
    const START: u8 = 1;
    const COVERED: u8 = 2;

    let mut selected = context.allocate_exact_bytes(input.len())?;
    selected.as_mut_bytes().fill(0);
    if let Some(pending) = pending {
        let body = SliceBody(input);
        for_merged(pending, &body, &profile.literals, |interval| {
            claim_interval(selected.as_mut_bytes(), interval.start, interval.end);
            Ok(())
        })?;
    }
    for expression in &profile.expressions {
        for matched in expression.find_iter(input) {
            claim_interval(selected.as_mut_bytes(), matched.start(), matched.end());
        }
    }

    let mut removed = 0usize;
    let mut count = 0usize;
    let mut cursor = 0usize;
    while cursor < input.len() {
        if selected.as_bytes()[cursor] != START {
            cursor += 1;
            continue;
        }
        count = count.checked_add(1).ok_or(RedactionError::OutputTooLarge)?;
        let start = cursor;
        cursor += 1;
        while cursor < input.len() && selected.as_bytes()[cursor] == COVERED {
            cursor += 1;
        }
        removed = removed
            .checked_add(cursor - start)
            .ok_or(RedactionError::OutputTooLarge)?;
    }
    if count == 0 {
        return Ok(None);
    }
    let output_len = checked_output_len(
        input.len(),
        removed,
        count,
        profile.replacement.len(),
        limit,
        kind,
    )?;
    let mut output = context.allocate_exact_bytes(output_len)?;
    let mut source = 0;
    let mut target = 0usize;
    while source < input.len() {
        if selected.as_bytes()[source] != START {
            output.as_mut_bytes()[target] = input[source];
            source += 1;
            target += 1;
            continue;
        }
        source += 1;
        while source < input.len() && selected.as_bytes()[source] == COVERED {
            source += 1;
        }
        let replacement = &profile.replacement;
        output.as_mut_bytes()[target..target + replacement.len()].copy_from_slice(replacement);
        target += replacement.len();
    }
    debug_assert_eq!(target, output_len);
    drop(selected);
    Ok(Some((output, count)))
}

fn claim_interval(selected: &mut [u8], start: usize, end: usize) {
    const START: u8 = 1;
    const COVERED: u8 = 2;

    if start >= end || end > selected.len() || selected[start..end].iter().any(|state| *state != 0)
    {
        return;
    }
    selected[start] = START;
    selected[start + 1..end].fill(COVERED);
}

fn for_merged<B: RedactionBody, Charge: crate::contracts::RedactionMatcherScratch>(
    pending: &mut PendingIntervals<Charge>,
    input: &B,
    matcher: &LiteralMatcher,
    mut callback: impl FnMut(Interval) -> Result<(), RedactionError>,
) -> Result<(), RedactionError> {
    let result = matcher.for_each_match(input, |interval| {
        pending.flush_through(
            interval.end.saturating_sub(matcher.horizon()),
            &mut callback,
        )?;
        pending.merge(interval)
    });
    match result {
        Ok(()) => pending.flush_all(&mut callback),
        Err(error) => {
            pending.clear();
            Err(error)
        }
    }
}

fn copy_to_exact<C: RedactionBufferContext>(
    context: &C,
    body: &C::Body,
) -> Result<C::ExactBytes, RedactionError> {
    let mut output = context.allocate_exact_bytes(body.len())?;
    let mut offset = 0usize;
    for segment in body.segments() {
        let segment = segment?;
        output.as_mut_bytes()[offset..offset + segment.len()].copy_from_slice(segment);
        offset += segment.len();
    }
    if offset != body.len() {
        return Err(BufferFailure::ReservationMismatch.into());
    }
    Ok(output)
}

fn exact_to_body<C: RedactionBufferContext>(
    context: &C,
    bytes: C::ExactBytes,
) -> Result<C::Body, RedactionError> {
    let mut output = context.reserve_output(bytes.as_bytes().len())?;
    output.try_extend(bytes.as_bytes())?;
    let body = output.finish()?;
    drop(bytes);
    Ok(body)
}

fn valid_utf8<B: RedactionBody>(body: &B) -> Result<bool, RedactionError> {
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;
    let mut valid = true;
    for segment in body.segments() {
        let mut segment = segment?;
        if !valid {
            continue;
        }
        if carry_len != 0 {
            let width = json::utf8_width(carry[0]);
            if width == 0 {
                valid = false;
                continue;
            }
            let copied = (width - carry_len).min(segment.len());
            carry[carry_len..carry_len + copied].copy_from_slice(&segment[..copied]);
            carry_len += copied;
            segment = &segment[copied..];
            if carry_len != width {
                continue;
            }
            if std::str::from_utf8(&carry[..width]).is_err() {
                valid = false;
                continue;
            }
            carry_len = 0;
        }
        if let Err(error) = std::str::from_utf8(segment) {
            if error.error_len().is_some() {
                valid = false;
                continue;
            }
            let tail = &segment[error.valid_up_to()..];
            if tail.len() > 3 {
                valid = false;
                continue;
            }
            carry[..tail.len()].copy_from_slice(tail);
            carry_len = tail.len();
        }
    }
    Ok(valid && carry_len == 0)
}

fn checked_output_len(
    input: usize,
    removed: usize,
    count: usize,
    replacement: usize,
    limit: usize,
    kind: PayloadKind,
) -> Result<usize, RedactionError> {
    input
        .checked_sub(removed)
        .and_then(|retained| {
            replacement
                .checked_mul(count)
                .and_then(|added| retained.checked_add(added))
        })
        .filter(|output| *output <= limit)
        .ok_or(RedactionError::PayloadTooLarge {
            payload: kind,
            limit,
        })
}

fn check_size(bytes: usize, limit: usize, payload: PayloadKind) -> Result<(), RedactionError> {
    if bytes > limit {
        return Err(RedactionError::PayloadTooLarge { payload, limit });
    }
    Ok(())
}
