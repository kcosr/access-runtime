use regex_automata::dfa::{StartKind, dense, regex::Regex as DfaRegex};
use regex_automata::nfa::thompson::{self, NFA, WhichCaptures};
use regex_automata::util::syntax;
use regex_automata::{MatchKind, MatchKind as RegexMatchKind};
use zeroize::Zeroizing;

use crate::contracts::{
    ExternalLiteralSlot, MAX_AUTHORED_INPUT_BYTES_PER_SNAPSHOT, MAX_AUTHORED_LITERAL_BYTES,
    MAX_AUTHORED_LITERAL_BYTES_PER_PROFILE, MAX_AUTHORED_LITERALS_PER_PROFILE,
    MAX_EXPRESSION_BYTES_PER_PROFILE, MAX_EXPRESSIONS_PER_PROFILE, MAX_EXTERNAL_SLOTS_PER_SNAPSHOT,
    MAX_MATCHER_BYTES_PER_PROFILE, MAX_MATCHER_BYTES_PER_SNAPSHOT,
    MAX_PREPARATION_BYTES_PER_SNAPSHOT, MAX_PROFILES, MAX_REPLACEMENT_BYTES, MAX_RULES_PER_PROFILE,
    PayloadClass, PrepareError, PrepareErrorKind, ProfileRepresentation, RedactionLimits,
    RedactionProfileSpec, RedactionProjection, RedactionSnapshotSpec, RulePayloads,
};
use crate::literal::{PatternRefs, common_prefix_len, projected_build_bytes};

const MAX_REGEX_DFA_BYTES: usize = 1024 * 1024;

pub(crate) struct PreparedRule {
    pub(crate) literals: Vec<Zeroizing<Box<[u8]>>>,
    pub(crate) external_slots: Box<[usize]>,
    pub(crate) expressions: Vec<DfaRegex>,
    pub(crate) payloads: RulePayloads,
}

impl PreparedRule {
    pub(crate) fn applies_to(&self, class: PayloadClass) -> bool {
        self.payloads.applies_to(class)
    }
}

pub(crate) struct PreparedProfile {
    pub(crate) id: http_access_types::StableId,
    pub(crate) representation: ProfileRepresentation,
    pub(crate) replacement: Zeroizing<Box<[u8]>>,
    pub(crate) limits: RedactionLimits,
    pub(crate) rules: Vec<PreparedRule>,
    pub(crate) expression_bytes: usize,
    pub(crate) projection: RedactionProjection,
    literal_projection: LiteralProjection,
}

#[derive(Clone, Copy)]
struct LiteralProjection {
    metrics: RedactionProjection,
    resident: usize,
    build: usize,
    staging_bytes: usize,
}

/// A product-neutral snapshot whose expressions have been compiled exactly once.
pub struct PreparedRedactionSnapshot {
    pub(crate) profiles: Vec<PreparedProfile>,
    pub(crate) slots: Vec<ExternalLiteralSlot>,
    pub(crate) expression_bytes: usize,
}

impl std::fmt::Debug for PreparedRedactionSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedRedactionSnapshot")
            .field("profile_count", &self.profiles.len())
            .field("external_slot_count", &self.slots.len())
            .field("compiled_expression_bytes", &self.expression_bytes)
            .finish()
    }
}

impl PreparedRedactionSnapshot {
    /// Validates neutral structure and compiles every expression once.
    ///
    /// Every profile is checked against its declared representation contract
    /// (rules that cannot be applied safely there are rejected). The returned
    /// value contains no product names, source
    /// locators, or environment access. Cancellation is checked before and
    /// after every expression compilation and between profiles.
    ///
    /// # Errors
    ///
    /// Returns a sanitized ordinal-only [`PrepareError`] for invalid shape,
    /// unsupported expressions, representation-unsafe rules, bounds,
    /// allocation failure, or cancellation.
    #[allow(clippy::too_many_lines)]
    pub fn prepare(
        spec: RedactionSnapshotSpec,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> Result<Self, PrepareError> {
        if spec.0.len() > MAX_PROFILES {
            return Err(error(0, None, None, PrepareErrorKind::InvalidCollection));
        }
        let mut total_slots = 0usize;
        let mut authored_input_bytes = 0usize;
        let mut max_rehome_bytes = 0usize;
        for (profile_index, profile) in spec.0.iter().enumerate() {
            if is_cancelled() {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::Cancelled,
                ));
            }
            if spec.0[..profile_index]
                .iter()
                .any(|existing| existing.id == profile.id)
            {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            if profile.replacement.len() > MAX_REPLACEMENT_BYTES
                || std::str::from_utf8(&profile.replacement).is_err()
                || profile.rules.is_empty()
                || profile.rules.len() > MAX_RULES_PER_PROFILE
            {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    if profile.rules.is_empty() || profile.rules.len() > MAX_RULES_PER_PROFILE {
                        PrepareErrorKind::InvalidCollection
                    } else {
                        PrepareErrorKind::InvalidLiteral
                    },
                ));
            }
            let representation = profile.representation;
            let class = representation.payload_class();
            authored_input_bytes = authored_input_bytes
                .checked_add(profile.replacement.len())
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
            max_rehome_bytes = max_rehome_bytes.max(profile.replacement.len());
            let mut profile_literals = 0usize;
            let mut profile_literal_bytes = 0usize;
            let mut profile_expressions = 0usize;
            let mut profile_expression_bytes = 0usize;
            let mut profile_slots = 0usize;
            for (rule_index, rule) in profile.rules.iter().enumerate() {
                if is_cancelled() {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::Cancelled,
                    ));
                }
                profile_literals = profile_literals
                    .checked_add(rule.literals.len())
                    .ok_or_else(|| {
                        error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::InvalidCollection,
                        )
                    })?;
                profile_expressions = profile_expressions
                    .checked_add(rule.expressions.len())
                    .ok_or_else(|| {
                        error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::InvalidCollection,
                        )
                    })?;
                profile_slots = profile_slots
                    .checked_add(rule.external_slots.len())
                    .ok_or_else(|| {
                        error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::InvalidCollection,
                        )
                    })?;
                let applicable = rule.payloads.applies_to(class);
                if applicable
                    && matches!(class, PayloadClass::Binary)
                    && !rule.expressions.is_empty()
                {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::UnsafeForRepresentation,
                    ));
                }
                if applicable
                    && representation.requires_fixed_length()
                    && !rule.external_slots.is_empty()
                {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::UnsafeForRepresentation,
                    ));
                }
                for (literal_index, literal) in rule.literals.iter().enumerate() {
                    if literal.is_empty()
                        || literal.len() > MAX_AUTHORED_LITERAL_BYTES
                        || (rule.payloads.applies_to(PayloadClass::Text)
                            && std::str::from_utf8(literal).is_err())
                    {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(literal_index),
                            PrepareErrorKind::InvalidLiteral,
                        ));
                    }
                    if applicable
                        && representation.requires_fixed_length()
                        && literal.len() != profile.replacement.len()
                    {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(literal_index),
                            PrepareErrorKind::UnsafeForRepresentation,
                        ));
                    }
                    profile_literal_bytes = profile_literal_bytes
                        .checked_add(literal.len())
                        .ok_or_else(|| {
                            error(
                                profile_index,
                                Some(rule_index),
                                Some(literal_index),
                                PrepareErrorKind::InvalidCollection,
                            )
                        })?;
                    max_rehome_bytes = max_rehome_bytes.max(literal.len());
                }
                for expression in &rule.expressions {
                    profile_expression_bytes = profile_expression_bytes
                        .checked_add(expression.len())
                        .ok_or_else(|| {
                            error(
                                profile_index,
                                Some(rule_index),
                                None,
                                PrepareErrorKind::InvalidCollection,
                            )
                        })?;
                }
            }
            if profile_literals > MAX_AUTHORED_LITERALS_PER_PROFILE
                || profile_literal_bytes > MAX_AUTHORED_LITERAL_BYTES_PER_PROFILE
                || profile_expressions > MAX_EXPRESSIONS_PER_PROFILE
                || profile_expression_bytes > MAX_EXPRESSION_BYTES_PER_PROFILE
                || profile_slots > profile.limits.max_external_literal_sources()
            {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            total_slots = total_slots.checked_add(profile_slots).ok_or_else(|| {
                error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                )
            })?;
            if total_slots > MAX_EXTERNAL_SLOTS_PER_SNAPSHOT {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            authored_input_bytes = authored_input_bytes
                .checked_add(profile_literal_bytes)
                .and_then(|bytes| bytes.checked_add(profile_expression_bytes))
                .filter(|bytes| *bytes <= MAX_AUTHORED_INPUT_BYTES_PER_SNAPSHOT)
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
        }
        let mut profiles = Vec::new();
        profiles
            .try_reserve_exact(spec.0.len())
            .map_err(|_| error(0, None, None, PrepareErrorKind::AllocationFailed))?;
        if profiles.capacity() != spec.0.len() {
            return Err(error(0, None, None, PrepareErrorKind::AllocationFailed));
        }
        let mut slots = Vec::<ExternalLiteralSlot>::new();
        slots
            .try_reserve_exact(total_slots)
            .map_err(|_| error(0, None, None, PrepareErrorKind::AllocationFailed))?;
        if slots.capacity() != total_slots {
            return Err(error(0, None, None, PrepareErrorKind::AllocationFailed));
        }
        let mut snapshot_expression_bytes = 0usize;
        let mut snapshot_projected_bytes = 0usize;
        let mut max_projection_staging_bytes = 0usize;

        for (profile_index, profile) in spec.0.into_iter().enumerate() {
            if is_cancelled() {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::Cancelled,
                ));
            }
            validate_profile_identity(&profiles, &profile, profile_index)?;
            if std::str::from_utf8(&profile.replacement).is_err() {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidLiteral,
                ));
            }
            if profile.rules.is_empty() || profile.rules.len() > MAX_RULES_PER_PROFILE {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            let authored_literal_count = profile
                .rules
                .iter()
                .map(|rule| rule.literals.len())
                .try_fold(0usize, usize::checked_add)
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
            let authored_literal_bytes = profile
                .rules
                .iter()
                .flat_map(|rule| &rule.literals)
                .map(Vec::len)
                .try_fold(0usize, usize::checked_add)
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
            if authored_literal_count > MAX_AUTHORED_LITERALS_PER_PROFILE
                || authored_literal_bytes > MAX_AUTHORED_LITERAL_BYTES_PER_PROFILE
            {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            let external_slot_count = profile
                .rules
                .iter()
                .map(|rule| rule.external_slots.len())
                .try_fold(0usize, usize::checked_add)
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
            if external_slot_count > profile.limits.max_external_literal_sources()
                || slots
                    .len()
                    .checked_add(external_slot_count)
                    .is_none_or(|count| count > MAX_EXTERNAL_SLOTS_PER_SNAPSHOT)
            {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            let literal_projection = projected_literals(&profile, profile_index)?;
            max_projection_staging_bytes =
                max_projection_staging_bytes.max(literal_projection.staging_bytes);
            snapshot_projected_bytes = snapshot_projected_bytes
                .checked_add(literal_projection.metrics.matcher_resident_bytes())
                .filter(|bytes| *bytes <= MAX_MATCHER_BYTES_PER_SNAPSHOT)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            let expression_count = profile
                .rules
                .iter()
                .map(|rule| rule.expressions.len())
                .try_fold(0usize, usize::checked_add)
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
            let expression_bytes = profile
                .rules
                .iter()
                .flat_map(|rule| &rule.expressions)
                .map(String::len)
                .try_fold(0usize, usize::checked_add)
                .ok_or_else(|| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::InvalidCollection,
                    )
                })?;
            if expression_count > MAX_EXPRESSIONS_PER_PROFILE
                || expression_bytes > MAX_EXPRESSION_BYTES_PER_PROFILE
            {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidCollection,
                ));
            }
            let mut rules = Vec::new();
            rules.try_reserve_exact(profile.rules.len()).map_err(|_| {
                error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::AllocationFailed,
                )
            })?;
            if rules.capacity() != profile.rules.len() {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::AllocationFailed,
                ));
            }
            let mut profile_expression_bytes = 0usize;
            let mut selects_original_matches = false;
            for (rule_index, rule) in profile.rules.into_iter().enumerate() {
                if is_cancelled() {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::Cancelled,
                    ));
                }
                if rule.literals.is_empty()
                    && rule.external_slots.is_empty()
                    && rule.expressions.is_empty()
                {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::InvalidCollection,
                    ));
                }
                if matches!(rule.payloads, RulePayloads::Binary) && !rule.expressions.is_empty() {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::InvalidExpression,
                    ));
                }
                let mut literals = Vec::new();
                literals
                    .try_reserve_exact(rule.literals.len())
                    .map_err(|_| {
                        error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::AllocationFailed,
                        )
                    })?;
                if literals.capacity() != rule.literals.len() {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::AllocationFailed,
                    ));
                }
                for (literal_index, literal) in rule.literals.into_iter().enumerate() {
                    if is_cancelled() {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(literal_index),
                            PrepareErrorKind::Cancelled,
                        ));
                    }
                    if literal.is_empty()
                        || literal.len() > MAX_AUTHORED_LITERAL_BYTES
                        || (rule.payloads.applies_to(PayloadClass::Text)
                            && std::str::from_utf8(&literal).is_err())
                    {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(literal_index),
                            PrepareErrorKind::InvalidLiteral,
                        ));
                    }
                    literals.push(exact_box(literal).map_err(|()| {
                        error(
                            profile_index,
                            Some(rule_index),
                            Some(literal_index),
                            PrepareErrorKind::AllocationFailed,
                        )
                    })?);
                }
                let mut slot_ordinals = Vec::new();
                slot_ordinals
                    .try_reserve_exact(rule.external_slots.len())
                    .map_err(|_| {
                        error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::AllocationFailed,
                        )
                    })?;
                if slot_ordinals.capacity() != rule.external_slots.len() {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::AllocationFailed,
                    ));
                }
                for slot in rule.external_slots {
                    if is_cancelled() {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::Cancelled,
                        ));
                    }
                    if slots.iter().any(|existing| existing.same_slot(&slot)) {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::InvalidCollection,
                        ));
                    }
                    let ordinal = slots.len();
                    slots.push(slot);
                    slot_ordinals.push(ordinal);
                }
                let mut expressions = Vec::new();
                expressions
                    .try_reserve_exact(rule.expressions.len())
                    .map_err(|_| {
                        error(
                            profile_index,
                            Some(rule_index),
                            None,
                            PrepareErrorKind::AllocationFailed,
                        )
                    })?;
                if expressions.capacity() != rule.expressions.len() {
                    return Err(error(
                        profile_index,
                        Some(rule_index),
                        None,
                        PrepareErrorKind::AllocationFailed,
                    ));
                }
                for (expression_index, expression) in rule.expressions.into_iter().enumerate() {
                    if is_cancelled() {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(expression_index),
                            PrepareErrorKind::Cancelled,
                        ));
                    }
                    let expression = Zeroizing::new(expression);
                    let applicable = rule
                        .payloads
                        .applies_to(profile.representation.payload_class());
                    let profile_remaining = MAX_MATCHER_BYTES_PER_PROFILE
                        .checked_sub(
                            literal_projection
                                .metrics
                                .matcher_resident_bytes()
                                .saturating_add(profile_expression_bytes),
                        )
                        .ok_or_else(|| {
                            error(
                                profile_index,
                                Some(rule_index),
                                Some(expression_index),
                                PrepareErrorKind::InvalidExpression,
                            )
                        })?;
                    let snapshot_remaining = MAX_MATCHER_BYTES_PER_SNAPSHOT
                        .checked_sub(
                            snapshot_projected_bytes.saturating_add(snapshot_expression_bytes),
                        )
                        .ok_or_else(|| {
                            error(
                                profile_index,
                                Some(rule_index),
                                Some(expression_index),
                                PrepareErrorKind::InvalidExpression,
                            )
                        })?;
                    let matcher =
                        build_regex(&expression, profile_remaining.min(snapshot_remaining))
                            .map_err(|()| {
                                error(
                                    profile_index,
                                    Some(rule_index),
                                    Some(expression_index),
                                    PrepareErrorKind::InvalidExpression,
                                )
                            })?;
                    if is_cancelled() {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(expression_index),
                            PrepareErrorKind::Cancelled,
                        ));
                    }
                    if applicable && expression_matches_empty(&expression) {
                        return Err(error(
                            profile_index,
                            Some(rule_index),
                            Some(expression_index),
                            PrepareErrorKind::InvalidExpression,
                        ));
                    }
                    selects_original_matches |= applicable;
                    let bytes = regex_resident_bytes(&matcher).ok_or_else(|| {
                        error(
                            profile_index,
                            Some(rule_index),
                            Some(expression_index),
                            PrepareErrorKind::InvalidExpression,
                        )
                    })?;
                    profile_expression_bytes = profile_expression_bytes
                        .checked_add(bytes)
                        .filter(|value| *value <= MAX_MATCHER_BYTES_PER_PROFILE)
                        .ok_or_else(|| {
                            error(
                                profile_index,
                                Some(rule_index),
                                Some(expression_index),
                                PrepareErrorKind::InvalidExpression,
                            )
                        })?;
                    snapshot_expression_bytes = snapshot_expression_bytes
                        .checked_add(bytes)
                        .filter(|value| *value <= MAX_MATCHER_BYTES_PER_SNAPSHOT)
                        .ok_or_else(|| {
                            error(
                                profile_index,
                                Some(rule_index),
                                Some(expression_index),
                                PrepareErrorKind::InvalidExpression,
                            )
                        })?;
                    expressions.push(matcher);
                }
                rules.push(PreparedRule {
                    literals,
                    external_slots: slot_ordinals.into_boxed_slice(),
                    expressions,
                    payloads: rule.payloads,
                });
            }
            let final_resident = literal_projection
                .metrics
                .matcher_resident_bytes()
                .checked_add(profile_expression_bytes)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            let _activation_peak = profile_expression_bytes
                .checked_add(literal_projection.build)
                .map(|build| build.max(final_resident))
                .filter(|peak| *peak <= MAX_MATCHER_BYTES_PER_PROFILE)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            let projection = RedactionProjection::new(
                literal_projection.metrics.matcher_scratch_bytes(),
                literal_projection
                    .metrics
                    .matcher_resident_bytes()
                    .checked_add(profile_expression_bytes)
                    .ok_or_else(|| {
                        error(profile_index, None, None, PrepareErrorKind::InvalidLimit)
                    })?,
                selects_original_matches,
            );
            profiles.push(PreparedProfile {
                id: profile.id,
                representation: profile.representation,
                replacement: exact_box(profile.replacement).map_err(|()| {
                    error(
                        profile_index,
                        None,
                        None,
                        PrepareErrorKind::AllocationFailed,
                    )
                })?,
                limits: profile.limits,
                rules,
                expression_bytes: profile_expression_bytes,
                projection,
                literal_projection,
            });
        }
        let mut literal_resident = 0usize;
        for (profile_index, profile) in profiles.iter().enumerate() {
            let base = snapshot_expression_bytes
                .checked_add(literal_resident)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            let build_peak = base
                .checked_add(profile.literal_projection.build)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            literal_resident = literal_resident
                .checked_add(profile.literal_projection.resident)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            let final_resident = snapshot_expression_bytes
                .checked_add(literal_resident)
                .ok_or_else(|| error(profile_index, None, None, PrepareErrorKind::InvalidLimit))?;
            if build_peak.max(final_resident) > MAX_MATCHER_BYTES_PER_SNAPSHOT {
                return Err(error(
                    profile_index,
                    None,
                    None,
                    PrepareErrorKind::InvalidLimit,
                ));
            }
        }
        authored_input_bytes
            .checked_add(snapshot_expression_bytes)
            .and_then(|bytes| bytes.checked_add(literal_resident))
            .and_then(|bytes| bytes.checked_add(max_rehome_bytes.max(max_projection_staging_bytes)))
            .filter(|bytes| *bytes <= MAX_PREPARATION_BYTES_PER_SNAPSHOT)
            .ok_or_else(|| error(0, None, None, PrepareErrorKind::InvalidLimit))?;
        if is_cancelled() {
            return Err(error(0, None, None, PrepareErrorKind::Cancelled));
        }
        Ok(Self {
            profiles,
            slots,
            expression_bytes: snapshot_expression_bytes,
        })
    }

    /// Returns the number of prepared profiles.
    #[must_use]
    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }
    /// Returns the number of anonymous external slots.
    #[must_use]
    pub fn external_slot_count(&self) -> usize {
        self.slots.len()
    }
    /// Returns compiled expression bytes retained before activation.
    #[must_use]
    pub fn compiled_expression_bytes(&self) -> usize {
        self.expression_bytes
    }

    /// Returns a checked pre-activation projection for one stable profile ID.
    #[must_use]
    pub fn profile_projection(
        &self,
        id: &http_access_types::StableId,
    ) -> Option<RedactionProjection> {
        self.profiles
            .iter()
            .find(|profile| &profile.id == id)
            .map(|profile| profile.projection)
    }
}

fn expression_matches_empty(expression: &str) -> bool {
    syntax::parse(expression).is_ok_and(|hir| hir.properties().minimum_len() == Some(0))
}

fn projected_literals(
    profile: &RedactionProfileSpec,
    profile_index: usize,
) -> Result<LiteralProjection, PrepareError> {
    let project_class = |class| -> Result<(usize, usize, usize, usize), PrepareErrorKind> {
        let mut horizon = 0usize;
        let mut authored_horizon = 0usize;
        let mut pattern_count = 0usize;
        let count = profile
            .rules
            .iter()
            .filter(|rule| rule.payloads.applies_to(class))
            .map(|rule| rule.literals.len())
            .try_fold(0usize, usize::checked_add)
            .ok_or(PrepareErrorKind::InvalidLimit)?;
        let mut raw_patterns = Vec::new();
        raw_patterns
            .try_reserve_exact(count)
            .map_err(|_| PrepareErrorKind::AllocationFailed)?;
        if raw_patterns.capacity() != count {
            return Err(PrepareErrorKind::AllocationFailed);
        }
        for rule in profile
            .rules
            .iter()
            .filter(|rule| rule.payloads.applies_to(class))
        {
            for literal in &rule.literals {
                horizon = horizon.max(literal.len());
                authored_horizon = authored_horizon.max(literal.len());
                pattern_count = pattern_count
                    .checked_add(1)
                    .ok_or(PrepareErrorKind::InvalidLimit)?;
                raw_patterns.push(literal.as_slice());
            }
            if !rule.external_slots.is_empty() {
                horizon = horizon.max(profile.limits.max_external_literal_bytes());
            }
        }
        let mut patterns =
            PatternRefs::new(raw_patterns).map_err(|_| PrepareErrorKind::AllocationFailed)?;
        patterns.sort_unstable();
        let mut added_states = 0usize;
        let mut previous: &[u8] = &[];
        for pattern in patterns.iter() {
            if *pattern == previous {
                continue;
            }
            added_states = added_states
                .checked_add(pattern.len() - common_prefix_len(previous, pattern))
                .ok_or(PrepareErrorKind::InvalidLimit)?;
            previous = pattern;
        }
        let states = if added_states == 0 {
            0
        } else {
            added_states
                .checked_add(1)
                .ok_or(PrepareErrorKind::InvalidLimit)?
        };
        let edges = states.saturating_sub(1);
        let resident =
            projected_resident_bytes(states, edges).ok_or(PrepareErrorKind::InvalidLimit)?;
        let scratch = horizon
            .checked_mul(2)
            .and_then(|value| value.checked_mul(std::mem::size_of::<usize>()))
            .ok_or(PrepareErrorKind::InvalidLimit)?;
        let build = projected_build_bytes(states, edges, authored_horizon, pattern_count)
            .ok_or(PrepareErrorKind::InvalidLimit)?;
        let staging = pattern_count
            .checked_mul(std::mem::size_of::<&[u8]>())
            .ok_or(PrepareErrorKind::InvalidLimit)?;
        Ok((resident, scratch, build, staging))
    };
    let (resident, scratch, build, staging_bytes) =
        project_class(profile.representation.payload_class())
            .map_err(|kind| error(profile_index, None, None, kind))?;
    if resident > MAX_MATCHER_BYTES_PER_PROFILE
        || scratch > crate::contracts::MAX_MATCHER_SCRATCH_BYTES
    {
        return Err(error(
            profile_index,
            None,
            None,
            PrepareErrorKind::InvalidLimit,
        ));
    }
    Ok(LiteralProjection {
        metrics: RedactionProjection::new(scratch, resident, false),
        resident,
        build,
        staging_bytes,
    })
}

fn projected_resident_bytes(states: usize, edges: usize) -> Option<usize> {
    states
        .checked_mul(4)?
        .checked_mul(std::mem::size_of::<usize>())?
        .checked_add(edges)?
        .checked_add(edges.checked_mul(std::mem::size_of::<usize>())?)
}

fn exact_box(value: Vec<u8>) -> Result<Zeroizing<Box<[u8]>>, ()> {
    let source = Zeroizing::new(value);
    let mut exact = Zeroizing::new(Vec::new());
    exact.try_reserve_exact(source.len()).map_err(|_| ())?;
    exact.extend_from_slice(&source);
    if exact.capacity() != exact.len() {
        return Err(());
    }
    Ok(Zeroizing::new(
        std::mem::take(&mut *exact).into_boxed_slice(),
    ))
}

fn validate_profile_identity(
    profiles: &[PreparedProfile],
    profile: &RedactionProfileSpec,
    profile_index: usize,
) -> Result<(), PrepareError> {
    if profiles.iter().any(|existing| existing.id == profile.id) {
        return Err(error(
            profile_index,
            None,
            None,
            PrepareErrorKind::InvalidCollection,
        ));
    }
    Ok(())
}

fn error(
    profile: usize,
    rule: Option<usize>,
    item: Option<usize>,
    kind: PrepareErrorKind,
) -> PrepareError {
    PrepareError {
        profile,
        rule,
        item,
        kind,
    }
}

fn build_regex(expression: &str, remaining: usize) -> Result<DfaRegex, ()> {
    let forward_limit = MAX_REGEX_DFA_BYTES.min(remaining / 3);
    if forward_limit == 0 {
        return Err(());
    }
    let forward_nfa = build_nfa(expression, false, forward_limit)?;
    let forward = build_dfa(&forward_nfa, false, forward_limit)?;
    drop(forward_nfa);
    let reverse_budget = remaining.checked_sub(forward.memory_usage()).ok_or(())?;
    let reverse_limit = MAX_REGEX_DFA_BYTES.min(reverse_budget / 3);
    if reverse_limit == 0 {
        return Err(());
    }
    let reverse_nfa = build_nfa(expression, true, reverse_limit)?;
    let reverse = build_dfa(&reverse_nfa, true, reverse_limit)?;
    if forward
        .memory_usage()
        .checked_add(reverse.memory_usage())
        .ok_or(())?
        > remaining
    {
        return Err(());
    }
    Ok(DfaRegex::builder().build_from_dfas(forward, reverse))
}

fn build_nfa(expression: &str, reverse: bool, limit: usize) -> Result<NFA, ()> {
    let mut compiler = NFA::compiler();
    compiler.configure(
        thompson::Config::new()
            .utf8(true)
            .reverse(reverse)
            .shrink(false)
            .which_captures(WhichCaptures::None)
            .nfa_size_limit(Some(limit)),
    );
    compiler.build(expression).map_err(|_| ())
}

fn build_dfa(nfa: &NFA, reverse: bool, limit: usize) -> Result<dense::DFA<Vec<u32>>, ()> {
    let config = dense::Config::new()
        .accelerate(false)
        .minimize(false)
        .prefilter(None)
        .dfa_size_limit(Some(limit))
        .determinize_size_limit(Some(limit));
    let config = if reverse {
        config
            .specialize_start_states(false)
            .start_kind(StartKind::Anchored)
            .match_kind(RegexMatchKind::All)
    } else {
        config
            .specialize_start_states(true)
            .start_kind(StartKind::Both)
            .match_kind(MatchKind::LeftmostFirst)
    };
    dense::Builder::new()
        .configure(config)
        .build_from_nfa(nfa)
        .map_err(|_| ())
}

pub(crate) fn regex_resident_bytes(expression: &DfaRegex) -> Option<usize> {
    expression
        .forward()
        .memory_usage()
        .checked_add(expression.reverse().memory_usage())
}
