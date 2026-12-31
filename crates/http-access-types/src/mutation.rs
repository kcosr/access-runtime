//! Checked ordinary header mutations and transactional application.

use std::collections::BTreeMap;
use std::fmt;

use memchr::memmem::Finder;

use crate::{HeaderField, HeaderName, HeaderValue};

const MAX_LITERAL_BYTES: usize = 64 * 1024;
const MAX_RESULT_BYTES: usize = 1024 * 1024;
const MAX_VALUES_PER_MUTATION: usize = 256;
const MAX_MUTATIONS_PER_BATCH: usize = 1_024;
pub(crate) const MAX_HEADER_MUTATION_BATCHES: usize = 16;
const HEADER_FIELD_ACCOUNTING_BYTES: usize = std::mem::size_of::<HeaderField>();

struct ReplacementMatcher<'a> {
    search: &'a [u8],
    replacement: &'a [u8],
    finder: Finder<'a>,
}

impl<'a> ReplacementMatcher<'a> {
    fn new(mutation: &'a HeaderMutation) -> Result<Self, MutationError> {
        let search = mutation.search().ok_or(MutationError::InvalidShape)?;
        let replacement = mutation.replacement().ok_or(MutationError::InvalidShape)?;
        Ok(Self {
            search,
            replacement,
            finder: Finder::new(search),
        })
    }
}

/// A header mutation operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderMutationOperation {
    /// Replace all current values with authored literals.
    Set,
    /// Append authored literals after current values.
    Append,
    /// Remove all current values.
    Remove,
    /// Replace every byte-exact occurrence in every current value.
    Replace,
}

/// A condition evaluated against presence at the containing batch's input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderMutationCondition {
    /// Apply regardless of original presence.
    Always,
    /// Apply only when the name was present at the containing batch's input.
    IfPresent,
    /// Apply only when the name was absent at the containing batch's input.
    IfAbsent,
}

/// A sanitized header-mutation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MutationError {
    /// A mutation's fields did not match its operation.
    InvalidShape,
    /// A credential, framing, routing, or hop-by-hop field was targeted.
    ForbiddenHeader,
    /// A literal, produced field, or complete result exceeded its bound.
    LimitExceeded,
    /// A produced byte sequence was not a valid HTTP field value.
    InvalidValue,
}

impl fmt::Display for MutationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidShape => "invalid header mutation shape",
            Self::ForbiddenHeader => "header mutation targets a forbidden field",
            Self::LimitExceeded => "header mutation result exceeds its bound",
            Self::InvalidValue => "header mutation produced an invalid value",
        })
    }
}

impl std::error::Error for MutationError {}

/// One checked ordinary header mutation.
#[derive(Clone, Eq, PartialEq)]
pub struct HeaderMutation {
    operation: HeaderMutationOperation,
    condition: HeaderMutationCondition,
    name: HeaderName,
    values: Vec<HeaderValue>,
    search: Option<Vec<u8>>,
    replacement: Option<Vec<u8>>,
}

/// One checked scope of ordered ordinary header mutations.
#[derive(Clone, Eq, PartialEq)]
pub struct HeaderMutationBatch {
    mutations: Vec<HeaderMutation>,
}

impl HeaderMutationBatch {
    /// Creates one nonempty bounded mutation scope.
    ///
    /// # Errors
    ///
    /// Rejects an empty batch or more than 1,024 mutations.
    pub fn new(mutations: Vec<HeaderMutation>) -> Result<Self, MutationError> {
        if mutations.is_empty() || mutations.len() > MAX_MUTATIONS_PER_BATCH {
            return Err(MutationError::InvalidShape);
        }
        Ok(Self { mutations })
    }

    /// Returns mutations in authored order.
    #[must_use]
    pub fn mutations(&self) -> &[HeaderMutation] {
        &self.mutations
    }
}

impl fmt::Debug for HeaderMutationBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderMutationBatch")
            .field("mutation_count", &self.mutations.len())
            .finish_non_exhaustive()
    }
}

impl HeaderMutation {
    /// Creates a checked `set` mutation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for an empty/oversized value set or forbidden name.
    pub fn set(
        condition: HeaderMutationCondition,
        name: HeaderName,
        values: Vec<HeaderValue>,
    ) -> Result<Self, MutationError> {
        Self::new(
            HeaderMutationOperation::Set,
            condition,
            name,
            values,
            None,
            None,
        )
    }

    /// Creates a checked `append` mutation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for an empty/oversized value set or forbidden name.
    pub fn append(
        condition: HeaderMutationCondition,
        name: HeaderName,
        values: Vec<HeaderValue>,
    ) -> Result<Self, MutationError> {
        Self::new(
            HeaderMutationOperation::Append,
            condition,
            name,
            values,
            None,
            None,
        )
    }

    /// Creates a checked `remove` mutation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for a forbidden name.
    pub fn remove(
        condition: HeaderMutationCondition,
        name: HeaderName,
    ) -> Result<Self, MutationError> {
        Self::new(
            HeaderMutationOperation::Remove,
            condition,
            name,
            Vec::new(),
            None,
            None,
        )
    }

    /// Creates a checked byte-exact `replace` mutation.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for empty/oversized search data, invalid
    /// replacement bytes, or a forbidden name.
    pub fn replace(
        condition: HeaderMutationCondition,
        name: HeaderName,
        search: Vec<u8>,
        replacement: Vec<u8>,
    ) -> Result<Self, MutationError> {
        Self::new(
            HeaderMutationOperation::Replace,
            condition,
            name,
            Vec::new(),
            Some(search),
            Some(replacement),
        )
    }

    fn new(
        operation: HeaderMutationOperation,
        condition: HeaderMutationCondition,
        name: HeaderName,
        values: Vec<HeaderValue>,
        search: Option<Vec<u8>>,
        replacement: Option<Vec<u8>>,
    ) -> Result<Self, MutationError> {
        if ordinary_forbidden_header(name.as_str()) {
            return Err(MutationError::ForbiddenHeader);
        }
        let literals_valid = values
            .iter()
            .all(|value| value.as_bytes().len() <= MAX_LITERAL_BYTES);
        let literal_total = values.iter().try_fold(0usize, |total, value| {
            total.checked_add(value.as_bytes().len())
        });
        let shape_valid = match operation {
            HeaderMutationOperation::Set | HeaderMutationOperation::Append => {
                !values.is_empty()
                    && values.len() <= MAX_VALUES_PER_MUTATION
                    && literals_valid
                    && literal_total.is_some_and(|total| total <= MAX_RESULT_BYTES)
                    && search.is_none()
                    && replacement.is_none()
            }
            HeaderMutationOperation::Remove => {
                values.is_empty() && search.is_none() && replacement.is_none()
            }
            HeaderMutationOperation::Replace => {
                values.is_empty()
                    && search
                        .as_deref()
                        .is_some_and(|value| !value.is_empty() && value.len() <= MAX_LITERAL_BYTES)
                    && replacement
                        .as_deref()
                        .is_some_and(|value| value.len() <= MAX_LITERAL_BYTES)
            }
        };
        if !shape_valid {
            return Err(MutationError::InvalidShape);
        }
        if let Some(value) = replacement.as_deref() {
            HeaderValue::validate(value).map_err(|_| MutationError::InvalidValue)?;
        }
        Ok(Self {
            operation,
            condition,
            name,
            values,
            search,
            replacement,
        })
    }

    /// Returns the operation.
    #[must_use]
    pub const fn operation(&self) -> HeaderMutationOperation {
        self.operation
    }

    /// Returns the original-presence condition.
    #[must_use]
    pub const fn condition(&self) -> HeaderMutationCondition {
        self.condition
    }

    /// Returns the target field name.
    #[must_use]
    pub const fn name(&self) -> &HeaderName {
        &self.name
    }

    /// Returns set/append literals, or an empty slice for other operations.
    #[must_use]
    pub fn values(&self) -> &[HeaderValue] {
        &self.values
    }

    /// Returns replacement search bytes.
    #[must_use]
    pub fn search(&self) -> Option<&[u8]> {
        self.search.as_deref()
    }

    /// Returns replacement bytes.
    #[must_use]
    pub fn replacement(&self) -> Option<&[u8]> {
        self.replacement.as_deref()
    }
}

impl fmt::Debug for HeaderMutation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderMutation")
            .field("operation", &self.operation)
            .field("condition", &self.condition)
            .field("name", &self.name)
            .field("value_count", &self.values.len())
            .field("search_length", &self.search.as_ref().map(Vec::len))
            .field(
                "replacement_length",
                &self.replacement.as_ref().map(Vec::len),
            )
            .finish_non_exhaustive()
    }
}

/// Applies ordered mutation scopes transactionally.
///
/// Each batch captures a fresh original-presence snapshot from the preceding
/// batch's complete result. Any failure discards every batch result.
///
/// # Errors
///
/// Returns a sanitized error without modifying `fields` when any produced
/// field or complete result exceeds its bound, or the batch count is exceeded.
pub fn apply_header_mutation_batches(
    fields: &[HeaderField],
    batches: &[HeaderMutationBatch],
) -> Result<Vec<HeaderField>, MutationError> {
    if batches.len() > MAX_HEADER_MUTATION_BATCHES {
        return Err(MutationError::LimitExceeded);
    }
    validate_fields_projection(fields)?;
    let mut result = fields.to_vec();
    for batch in batches {
        result = apply_header_mutation_batch(&result, batch.mutations())?;
    }
    Ok(result)
}

fn apply_header_mutation_batch(
    fields: &[HeaderField],
    mutations: &[HeaderMutation],
) -> Result<Vec<HeaderField>, MutationError> {
    if fields
        .iter()
        .any(|field| field.value().as_bytes().len() > MAX_LITERAL_BYTES)
    {
        return Err(MutationError::LimitExceeded);
    }
    validate_fields_projection(fields)?;
    let mut grouped: BTreeMap<HeaderName, Vec<HeaderValue>> = BTreeMap::new();
    for field in fields {
        grouped
            .entry(field.name().clone())
            .or_default()
            .push(field.value().clone());
    }
    let presence = grouped
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    for mutation in mutations {
        let was_present = presence.contains(mutation.name());
        let applies = match mutation.condition() {
            HeaderMutationCondition::Always => true,
            HeaderMutationCondition::IfPresent => was_present,
            HeaderMutationCondition::IfAbsent => !was_present,
        };
        if !applies {
            continue;
        }
        let replacement_matcher = (mutation.operation() == HeaderMutationOperation::Replace)
            .then(|| ReplacementMatcher::new(mutation))
            .transpose()?;
        validate_projected_mutation(&grouped, mutation, replacement_matcher.as_ref())?;
        match mutation.operation() {
            HeaderMutationOperation::Set => {
                grouped.insert(mutation.name().clone(), mutation.values().to_vec());
            }
            HeaderMutationOperation::Append => {
                grouped
                    .entry(mutation.name().clone())
                    .or_default()
                    .extend_from_slice(mutation.values());
            }
            HeaderMutationOperation::Remove => {
                grouped.remove(mutation.name());
            }
            HeaderMutationOperation::Replace => {
                let Some(values) = grouped.get_mut(mutation.name()) else {
                    continue;
                };
                let matcher = replacement_matcher
                    .as_ref()
                    .ok_or(MutationError::InvalidShape)?;
                for value in values {
                    let replaced = replace_projected(value.as_bytes(), matcher)?;
                    *value = HeaderValue::new(replaced).map_err(|_| MutationError::InvalidValue)?;
                }
            }
        }
        validate_projection(&grouped)?;
    }

    validate_projection(&grouped)?;
    Ok(grouped
        .into_iter()
        .flat_map(|(name, values)| {
            values
                .into_iter()
                .map(move |value| HeaderField::new(name.clone(), value))
        })
        .collect())
}

fn projected_replacement_len(
    input: &[u8],
    matcher: &ReplacementMatcher<'_>,
) -> Result<usize, MutationError> {
    let occurrence_count = matcher.finder.find_iter(input).count();
    let removed = occurrence_count
        .checked_mul(matcher.search.len())
        .ok_or(MutationError::LimitExceeded)?;
    let added = occurrence_count
        .checked_mul(matcher.replacement.len())
        .ok_or(MutationError::LimitExceeded)?;
    let projected = input
        .len()
        .checked_sub(removed)
        .and_then(|value| value.checked_add(added))
        .ok_or(MutationError::LimitExceeded)?;
    (projected <= MAX_LITERAL_BYTES)
        .then_some(projected)
        .ok_or(MutationError::LimitExceeded)
}

fn validate_projected_mutation(
    grouped: &BTreeMap<HeaderName, Vec<HeaderValue>>,
    mutation: &HeaderMutation,
    replacement_matcher: Option<&ReplacementMatcher<'_>>,
) -> Result<(), MutationError> {
    let mut total = 0usize;
    for (name, values) in grouped {
        if name == mutation.name() {
            continue;
        }
        add_values_projection(&mut total, name, values)?;
    }
    let current = grouped.get(mutation.name()).map_or(&[][..], Vec::as_slice);
    match mutation.operation() {
        HeaderMutationOperation::Set => {
            add_values_projection(&mut total, mutation.name(), mutation.values())?;
        }
        HeaderMutationOperation::Append => {
            for value in current.iter().chain(mutation.values()) {
                if value.as_bytes().len() > MAX_LITERAL_BYTES {
                    return Err(MutationError::LimitExceeded);
                }
                total = total
                    .checked_add(field_projection_bytes(
                        mutation.name(),
                        value.as_bytes().len(),
                    )?)
                    .ok_or(MutationError::LimitExceeded)?;
            }
        }
        HeaderMutationOperation::Remove => {}
        HeaderMutationOperation::Replace => {
            let matcher = replacement_matcher.ok_or(MutationError::InvalidShape)?;
            for value in current {
                total = total
                    .checked_add(field_projection_bytes(
                        mutation.name(),
                        projected_replacement_len(value.as_bytes(), matcher)?,
                    )?)
                    .ok_or(MutationError::LimitExceeded)?;
            }
        }
    }
    (total <= MAX_RESULT_BYTES)
        .then_some(())
        .ok_or(MutationError::LimitExceeded)
}

fn replace_projected(
    input: &[u8],
    matcher: &ReplacementMatcher<'_>,
) -> Result<Vec<u8>, MutationError> {
    let projected = projected_replacement_len(input, matcher)?;

    let mut output = Vec::new();
    output
        .try_reserve_exact(projected)
        .map_err(|_| MutationError::LimitExceeded)?;
    let mut cursor = 0;
    for position in matcher.finder.find_iter(input) {
        output.extend_from_slice(&input[cursor..position]);
        output.extend_from_slice(matcher.replacement);
        cursor = position + matcher.search.len();
    }
    output.extend_from_slice(&input[cursor..]);
    Ok(output)
}

fn validate_projection(
    grouped: &BTreeMap<HeaderName, Vec<HeaderValue>>,
) -> Result<(), MutationError> {
    let mut total = 0usize;
    for (name, values) in grouped {
        add_values_projection(&mut total, name, values)?;
    }
    (total <= MAX_RESULT_BYTES)
        .then_some(())
        .ok_or(MutationError::LimitExceeded)
}

fn validate_fields_projection(fields: &[HeaderField]) -> Result<(), MutationError> {
    let mut total = 0usize;
    for field in fields {
        total = total
            .checked_add(field_projection_bytes(
                field.name(),
                field.value().as_bytes().len(),
            )?)
            .ok_or(MutationError::LimitExceeded)?;
    }
    (total <= MAX_RESULT_BYTES)
        .then_some(())
        .ok_or(MutationError::LimitExceeded)
}

fn add_values_projection(
    total: &mut usize,
    name: &HeaderName,
    values: &[HeaderValue],
) -> Result<(), MutationError> {
    for value in values {
        if value.as_bytes().len() > MAX_LITERAL_BYTES {
            return Err(MutationError::LimitExceeded);
        }
        *total = total
            .checked_add(field_projection_bytes(name, value.as_bytes().len())?)
            .ok_or(MutationError::LimitExceeded)?;
    }
    Ok(())
}

fn field_projection_bytes(name: &HeaderName, value_bytes: usize) -> Result<usize, MutationError> {
    HEADER_FIELD_ACCOUNTING_BYTES
        .checked_add(name.as_str().len())
        .and_then(|total| total.checked_add(value_bytes))
        .ok_or(MutationError::LimitExceeded)
}

pub(crate) fn ordinary_forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | crate::HTTP_IDENTITY_TOKEN_HEADER
            | "proxy-authorization"
            | "proxy-authenticate"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "host"
            | "content-length"
            | "content-encoding"
            | "cookie"
            | "set-cookie"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, value: &[u8]) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name).unwrap(),
            HeaderValue::new(value.to_vec()).unwrap(),
        )
    }

    #[test]
    fn conditions_use_one_original_presence_snapshot() {
        let name = HeaderName::new("x-test").unwrap();
        let mutations = vec![
            HeaderMutation::remove(HeaderMutationCondition::Always, name.clone()).unwrap(),
            HeaderMutation::append(
                HeaderMutationCondition::IfPresent,
                name,
                vec![HeaderValue::new(b"after".to_vec()).unwrap()],
            )
            .unwrap(),
        ];
        let batch = HeaderMutationBatch::new(mutations).unwrap();
        let result =
            apply_header_mutation_batches(&[field("x-test", b"before")], &[batch]).unwrap();
        assert_eq!(result[0].value().as_bytes(), b"after");
    }

    #[test]
    fn replacement_is_byte_exact_and_bounded() {
        let mutation = HeaderMutation::replace(
            HeaderMutationCondition::Always,
            HeaderName::new("x-test").unwrap(),
            b"aa".to_vec(),
            b"b".to_vec(),
        )
        .unwrap();
        let batch = HeaderMutationBatch::new(vec![mutation]).unwrap();
        let result = apply_header_mutation_batches(&[field("x-test", b"aaaaa")], &[batch]).unwrap();
        assert_eq!(result[0].value().as_bytes(), b"bba");
    }

    #[test]
    fn replacement_handles_maximum_near_match_without_quadratic_scanning() {
        let mut input = vec![b'a'; MAX_LITERAL_BYTES];
        input[MAX_LITERAL_BYTES - 1] = b'b';
        let mut search = vec![b'a'; MAX_LITERAL_BYTES / 2];
        search[MAX_LITERAL_BYTES / 2 - 1] = b'c';
        let mutation = HeaderMutation::replace(
            HeaderMutationCondition::Always,
            HeaderName::new("x-test").unwrap(),
            search,
            b"replacement".to_vec(),
        )
        .unwrap();
        let batch = HeaderMutationBatch::new(vec![mutation]).unwrap();

        let result = apply_header_mutation_batches(&[field("x-test", &input)], &[batch]).unwrap();
        assert_eq!(result[0].value().as_bytes(), input);
    }

    #[test]
    fn replacement_reuses_maximum_needle_across_many_small_values() {
        let name = HeaderName::new("x-test").unwrap();
        let value_count = MAX_RESULT_BYTES / field_projection_bytes(&name, 0).unwrap() - 1;
        let fields = (0..value_count)
            .map(|_| HeaderField::new(name.clone(), HeaderValue::new(Vec::new()).unwrap()))
            .collect::<Vec<_>>();
        let mutation = HeaderMutation::replace(
            HeaderMutationCondition::Always,
            name,
            vec![b'a'; MAX_LITERAL_BYTES],
            b"replacement".to_vec(),
        )
        .unwrap();
        let batch = HeaderMutationBatch::new(vec![mutation]).unwrap();

        let result = apply_header_mutation_batches(&fields, &[batch]).unwrap();
        assert_eq!(result, fields);
    }

    #[test]
    fn mutation_batch_bounds_are_exact() {
        let mutation = HeaderMutation::remove(
            HeaderMutationCondition::Always,
            HeaderName::new("x-test").unwrap(),
        )
        .unwrap();

        assert_eq!(
            HeaderMutationBatch::new(Vec::new()),
            Err(MutationError::InvalidShape)
        );
        assert!(HeaderMutationBatch::new(vec![mutation.clone(); 1_024]).is_ok());
        assert_eq!(
            HeaderMutationBatch::new(vec![mutation; 1_025]),
            Err(MutationError::InvalidShape)
        );
    }

    #[test]
    fn mutation_batch_section_bounds_are_exact() {
        let mutation = HeaderMutation::remove(
            HeaderMutationCondition::Always,
            HeaderName::new("x-test").unwrap(),
        )
        .unwrap();
        let batch = HeaderMutationBatch::new(vec![mutation]).unwrap();

        assert!(apply_header_mutation_batches(&[], &vec![batch.clone(); 16]).is_ok());
        assert_eq!(
            apply_header_mutation_batches(&[], &vec![batch; 17]),
            Err(MutationError::LimitExceeded)
        );
    }

    #[test]
    fn credential_and_framing_fields_are_forbidden() {
        for name in [
            "authorization",
            "x-aw-identity-token",
            "proxy-authorization",
            "proxy-authenticate",
            "content-length",
            "content-encoding",
            "cookie",
            "set-cookie",
        ] {
            assert_eq!(
                HeaderMutation::remove(
                    HeaderMutationCondition::Always,
                    HeaderName::new(name).unwrap()
                ),
                Err(MutationError::ForbiddenHeader)
            );
        }
    }

    #[test]
    fn oversized_retained_fields_fail_transactionally() {
        let large = field("x-large", &vec![b'a'; MAX_LITERAL_BYTES + 1]);
        let add_other = HeaderMutation::set(
            HeaderMutationCondition::Always,
            HeaderName::new("x-other").unwrap(),
            vec![HeaderValue::new(b"ok".to_vec()).unwrap()],
        )
        .unwrap();
        assert_eq!(
            apply_header_mutation_batches(
                std::slice::from_ref(&large),
                &[HeaderMutationBatch::new(vec![add_other]).unwrap()],
            ),
            Err(MutationError::LimitExceeded)
        );

        let touch_large = HeaderMutation::append(
            HeaderMutationCondition::Always,
            HeaderName::new("x-large").unwrap(),
            vec![HeaderValue::new(b"more".to_vec()).unwrap()],
        )
        .unwrap();
        assert_eq!(
            apply_header_mutation_batches(
                &[large],
                &[HeaderMutationBatch::new(vec![touch_large]).unwrap()],
            ),
            Err(MutationError::LimitExceeded)
        );
    }

    #[test]
    fn complete_result_bound_includes_untouched_fields_and_metadata() {
        let fields = (0..15)
            .map(|index| {
                field(
                    &format!("x-retained-{index}"),
                    &vec![b'a'; MAX_LITERAL_BYTES],
                )
            })
            .collect::<Vec<_>>();
        let mutation = HeaderMutation::set(
            HeaderMutationCondition::Always,
            HeaderName::new("x-added").unwrap(),
            vec![HeaderValue::new(vec![b'b'; MAX_LITERAL_BYTES]).unwrap()],
        )
        .unwrap();

        assert_eq!(
            apply_header_mutation_batches(
                &fields,
                &[HeaderMutationBatch::new(vec![mutation]).unwrap()],
            ),
            Err(MutationError::LimitExceeded)
        );
    }

    #[test]
    fn batches_refresh_presence_and_fail_transactionally() {
        let name = HeaderName::new("x-scope").unwrap();
        let remove = HeaderMutationBatch::new(vec![
            HeaderMutation::remove(HeaderMutationCondition::Always, name.clone()).unwrap(),
        ])
        .unwrap();
        let add_if_absent = HeaderMutationBatch::new(vec![
            HeaderMutation::append(
                HeaderMutationCondition::IfAbsent,
                name,
                vec![HeaderValue::new(b"second-scope".to_vec()).unwrap()],
            )
            .unwrap(),
        ])
        .unwrap();

        let result = apply_header_mutation_batches(
            &[field("x-scope", b"original")],
            &[remove, add_if_absent],
        )
        .unwrap();
        assert_eq!(result[0].value().as_bytes(), b"second-scope");

        let successful = HeaderMutationBatch::new(vec![
            HeaderMutation::set(
                HeaderMutationCondition::Always,
                HeaderName::new("x-first").unwrap(),
                vec![HeaderValue::new(b"applied".to_vec()).unwrap()],
            )
            .unwrap(),
        ])
        .unwrap();
        let oversized = HeaderMutationBatch::new(vec![
            HeaderMutation::append(
                HeaderMutationCondition::Always,
                HeaderName::new("x-large").unwrap(),
                vec![HeaderValue::new(vec![b'x'; MAX_LITERAL_BYTES]).unwrap(); 16],
            )
            .unwrap(),
        ])
        .unwrap();
        let original = vec![field("x-keep", b"unchanged")];
        assert_eq!(
            apply_header_mutation_batches(&original, &[successful, oversized]),
            Err(MutationError::LimitExceeded)
        );
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].value().as_bytes(), b"unchanged");
    }
}
