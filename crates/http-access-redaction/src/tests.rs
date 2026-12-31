use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use http_access_conformance::{
    FixtureRedactionClass, FixtureRedactionExpected, FixtureRedactionPayloads, load_redaction_suite,
};
use http_access_types::{RedactionRef, SnapshotIdentity, StableId};
use zeroize::Zeroizing;

use crate::*;

#[derive(Debug)]
struct TestBody {
    brand: Arc<()>,
    segments: Vec<Vec<u8>>,
    visits: Rc<Cell<usize>>,
    failure_at: Option<usize>,
    failure_traversal: Option<usize>,
    next_traversal: Rc<Cell<usize>>,
}

impl TestBody {
    fn new(brand: &Arc<()>, bytes: &[u8]) -> Self {
        Self::segmented(brand, bytes, 2)
    }
    fn segmented(brand: &Arc<()>, bytes: &[u8], segment_len: usize) -> Self {
        Self::from_segments(
            brand,
            bytes.chunks(segment_len).map(<[u8]>::to_vec).collect(),
        )
    }
    fn from_segments(brand: &Arc<()>, segments: Vec<Vec<u8>>) -> Self {
        Self {
            brand: brand.clone(),
            segments,
            visits: Rc::new(Cell::new(0)),
            failure_at: None,
            failure_traversal: None,
            next_traversal: Rc::new(Cell::new(0)),
        }
    }
    fn bytes(&self) -> Vec<u8> {
        self.segments.concat()
    }
    fn visits(&self) -> Rc<Cell<usize>> {
        self.visits.clone()
    }
    fn fail_at(mut self, ordinal: usize) -> Self {
        self.failure_at = Some(ordinal);
        self
    }
    fn fail_on_traversal(mut self, traversal: usize, ordinal: usize) -> Self {
        self.failure_at = Some(ordinal);
        self.failure_traversal = Some(traversal);
        self
    }
}

struct TestSegments<'a> {
    body: &'a TestBody,
    traversal: usize,
    next: usize,
}

impl<'a> Iterator for TestSegments<'a> {
    type Item = Result<&'a [u8], BufferFailure>;

    fn next(&mut self) -> Option<Self::Item> {
        let segment = self.body.segments.get(self.next)?;
        let ordinal = self.next;
        self.next += 1;
        self.body.visits.set(self.body.visits.get() + 1);
        if self.body.failure_at == Some(ordinal)
            && self
                .body
                .failure_traversal
                .is_none_or(|traversal| traversal == self.traversal)
        {
            Some(Err(BufferFailure::CapacityExhausted))
        } else {
            Some(Ok(segment))
        }
    }
}

impl RedactionBody for TestBody {
    type Segments<'a> = TestSegments<'a>;

    fn len(&self) -> usize {
        self.segments.iter().map(Vec::len).sum()
    }

    fn segments(&self) -> Self::Segments<'_> {
        let traversal = self.next_traversal.get();
        self.next_traversal.set(traversal + 1);
        TestSegments {
            body: self,
            traversal,
            next: 0,
        }
    }
}

struct TestExact(Zeroizing<Box<[u8]>>);
impl RedactionExactBytes for TestExact {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

struct TestOutput {
    brand: Arc<()>,
    expected: usize,
    bytes: Zeroizing<Vec<u8>>,
    _live: TestOutputLive,
}

struct TestOutputLive {
    live: Rc<Cell<usize>>,
}

impl Drop for TestOutputLive {
    fn drop(&mut self) {
        self.live.set(self.live.get() - 1);
    }
}

impl RedactionOutput for TestOutput {
    type Body = TestBody;
    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), BufferFailure> {
        if self.bytes.len() + bytes.len() > self.expected {
            return Err(BufferFailure::ReservationMismatch);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    fn finish(self) -> Result<Self::Body, BufferFailure> {
        if self.bytes.len() != self.expected {
            return Err(BufferFailure::ReservationMismatch);
        }
        Ok(TestBody::new(&self.brand, &self.bytes))
    }
}

struct TestScratch {
    live: Rc<Cell<usize>>,
    dirty_on_drop: Rc<Cell<bool>>,
    starts: Zeroizing<Vec<usize>>,
    ends: Zeroizing<Vec<usize>>,
}
impl RedactionMatcherScratch for TestScratch {
    fn interval_capacity(&self) -> usize {
        self.starts.len()
    }
    fn interval(&self, index: usize) -> (usize, usize) {
        (self.starts[index], self.ends[index])
    }
    fn set_interval(&mut self, index: usize, start: usize, end: usize) {
        self.starts[index] = start;
        self.ends[index] = end;
    }
}
impl Drop for TestScratch {
    fn drop(&mut self) {
        if self.starts.iter().any(|value| *value != 0) || self.ends.iter().any(|value| *value != 0)
        {
            self.dirty_on_drop.set(true);
        }
        self.live.set(self.live.get() - 1);
    }
}

struct TestContext {
    brand: Arc<()>,
    output_calls: Cell<usize>,
    output_live: Rc<Cell<usize>>,
    exact_calls: Cell<usize>,
    scratch_calls: Cell<usize>,
    scratch_live: Rc<Cell<usize>>,
    scratch_dirty_on_drop: Rc<Cell<bool>>,
    fail_output: Cell<bool>,
    fail_exact: Cell<bool>,
    fail_scratch: Cell<bool>,
}
impl TestContext {
    fn new() -> Self {
        Self {
            brand: Arc::new(()),
            output_calls: Cell::new(0),
            output_live: Rc::new(Cell::new(0)),
            exact_calls: Cell::new(0),
            scratch_calls: Cell::new(0),
            scratch_live: Rc::new(Cell::new(0)),
            scratch_dirty_on_drop: Rc::new(Cell::new(false)),
            fail_output: Cell::new(false),
            fail_exact: Cell::new(false),
            fail_scratch: Cell::new(false),
        }
    }
}
impl RedactionBufferContext for TestContext {
    type Body = TestBody;
    type Output = TestOutput;
    type ExactBytes = TestExact;
    type ScratchCharge = TestScratch;
    fn validate_body(&self, body: &Self::Body) -> Result<(), BufferFailure> {
        if Arc::ptr_eq(&self.brand, &body.brand) {
            Ok(())
        } else {
            Err(BufferFailure::ForeignBody)
        }
    }
    fn reserve_output(&self, len: usize) -> Result<Self::Output, BufferFailure> {
        self.output_calls.set(self.output_calls.get() + 1);
        if self.fail_output.replace(false) {
            return Err(BufferFailure::AllocationFailed);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(len)
            .map_err(|_| BufferFailure::AllocationFailed)?;
        self.output_live.set(self.output_live.get() + 1);
        Ok(TestOutput {
            brand: self.brand.clone(),
            expected: len,
            bytes,
            _live: TestOutputLive {
                live: self.output_live.clone(),
            },
        })
    }
    fn allocate_exact_bytes(&self, len: usize) -> Result<Self::ExactBytes, BufferFailure> {
        self.exact_calls.set(self.exact_calls.get() + 1);
        if self.fail_exact.replace(false) {
            return Err(BufferFailure::AllocationFailed);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| BufferFailure::AllocationFailed)?;
        bytes.resize(len, 0);
        Ok(TestExact(Zeroizing::new(bytes.into_boxed_slice())))
    }
    fn charge_scratch(&self, bytes: usize) -> Result<Self::ScratchCharge, BufferFailure> {
        self.scratch_calls.set(self.scratch_calls.get() + 1);
        if self.fail_scratch.replace(false) {
            return Err(BufferFailure::CapacityExhausted);
        }
        let element_bytes = std::mem::size_of::<usize>()
            .checked_mul(2)
            .ok_or(BufferFailure::AllocationFailed)?;
        let capacity = bytes / element_bytes;
        if capacity.checked_mul(element_bytes) != Some(bytes) {
            return Err(BufferFailure::ReservationMismatch);
        }
        self.scratch_live.set(self.scratch_live.get() + 1);
        Ok(TestScratch {
            live: self.scratch_live.clone(),
            dirty_on_drop: self.scratch_dirty_on_drop.clone(),
            starts: Zeroizing::new(vec![0; capacity]),
            ends: Zeroizing::new(vec![0; capacity]),
        })
    }
}

fn payloads(value: FixtureRedactionPayloads) -> RulePayloads {
    match value {
        FixtureRedactionPayloads::Text => RulePayloads::Text,
        FixtureRedactionPayloads::Binary => RulePayloads::Binary,
        FixtureRedactionPayloads::Both => RulePayloads::Both,
    }
}

const TEXT: ProfileRepresentation = ProfileRepresentation::Text;
const OPAQUE: ProfileRepresentation = ProfileRepresentation::OpaqueBinary {
    length_changes_safe: true,
};

fn json_representation() -> ProfileRepresentation {
    ProfileRepresentation::Json(JsonBounds::new(32, 4_096).unwrap())
}

fn limits(limit: usize) -> RedactionLimits {
    let external = limit.min(MAX_EXTERNAL_LITERAL_BYTES);
    RedactionLimits::new(limit, limit, limit, limit, false, 8, external, external).unwrap()
}

#[test]
fn redaction_outcome_debug_never_exposes_the_body() {
    struct SensitiveBody(&'static str);

    impl std::fmt::Debug for SensitiveBody {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(self.0)
        }
    }

    let outcome =
        RedactionOutcome::new(SensitiveBody("sentinel-secret-body"), 3, PayloadClass::Text);
    let rendered = format!("{outcome:?}");

    assert_eq!(
        rendered,
        "RedactionOutcome { replacements: 3, class: Text, .. }"
    );
    assert!(!rendered.contains("sentinel-secret-body"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn authoritative_redaction_corpus_matches_safe_segmented_engine() {
    for case in load_redaction_suite().unwrap().into_cases() {
        let mut bindings = Vec::new();
        let rules = case
            .rules
            .into_iter()
            .map(|rule| {
                let mut slots = Vec::new();
                for literal in rule.external_literals {
                    let slot = ExternalLiteralSlot::new();
                    slots.push(slot.clone());
                    bindings.push(ExternalLiteralBinding::new(
                        slot,
                        SecretLiteral::new(literal.as_bytes().to_vec()).unwrap(),
                    ));
                }
                RedactionRuleSpec::new(
                    rule.literals
                        .into_iter()
                        .map(|literal| literal.as_bytes().to_vec())
                        .collect(),
                    slots,
                    rule.expressions,
                    payloads(rule.payloads),
                )
            })
            .collect();
        let limits = RedactionLimits::new(
            case.limit,
            case.limit,
            case.limit,
            case.limit,
            false,
            64,
            case.limit,
            case.limit * 8,
        )
        .unwrap();
        let (representation, class) = match case.class {
            FixtureRedactionClass::Text => (TEXT, PayloadClass::Text),
            FixtureRedactionClass::Binary => (OPAQUE, PayloadClass::Binary),
        };
        let id = StableId::new(case.id.clone()).unwrap();
        let prepared = PreparedRedactionSnapshot::prepare(
            RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
                id.clone(),
                representation,
                case.replacement.as_bytes().to_vec(),
                limits,
                rules,
            )]),
            || false,
        );
        let prepared = prepared.unwrap_or_else(|error| panic!("{}: {error:?}", case.id));
        let identity = SnapshotIdentity::new();
        let snapshot =
            RedactionSnapshot::activate(identity.clone(), 7, prepared, bindings, || false).unwrap();
        let reference = RedactionRef::new(identity, id, 7).unwrap();
        let profile = snapshot.profile(&reference).unwrap();
        let context = TestContext::new();
        let result = profile.redact_websocket_message(
            &context,
            TestBody::new(&context.brand, case.input.as_bytes()),
            class,
        );
        match case.expected {
            FixtureRedactionExpected::Redacted {
                bytes,
                replacements,
            } => {
                let outcome = result.unwrap();
                assert_eq!(outcome.replacements(), replacements, "{}", case.id);
                assert_eq!(outcome.class(), class, "{}", case.id);
                let output = outcome.into_body().bytes();
                assert_eq!(output, bytes.as_bytes(), "{}", case.id);
            }
            FixtureRedactionExpected::InvalidText => {
                assert_eq!(result.unwrap_err(), RedactionError::InvalidText);
            }
            FixtureRedactionExpected::PayloadTooLarge => assert!(matches!(
                result,
                Err(RedactionError::PayloadTooLarge { .. })
            )),
        }
    }
}

fn one_profile(slot: ExternalLiteralSlot) -> (PreparedRedactionSnapshot, StableId) {
    let id = StableId::new("profile").unwrap();
    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
    let spec = RedactionProfileSpec::new(
        id.clone(),
        TEXT,
        b"X".to_vec(),
        limits,
        vec![RedactionRuleSpec::new(
            vec![b"authored".to_vec()],
            vec![slot],
            vec!["token-[0-9]+".to_owned()],
            RulePayloads::Text,
        )],
    );
    (
        PreparedRedactionSnapshot::prepare(RedactionSnapshotSpec::new(vec![spec]), || false)
            .unwrap(),
        id,
    )
}

#[test]
fn slots_and_references_are_exactly_bound() {
    let slot = ExternalLiteralSlot::new();
    let (prepared, _) = one_profile(slot.clone());
    assert!(
        prepared
            .profile_projection(&StableId::new("profile").unwrap())
            .unwrap()
            .matcher_scratch_bytes()
            >= 64 * 2 * std::mem::size_of::<usize>()
    );
    assert_eq!(
        prepared
            .profile_projection(&StableId::new("profile").unwrap())
            .unwrap()
            .match_selection_bytes(4_096),
        4_096
    );
    assert!(matches!(
        RedactionSnapshot::activate(SnapshotIdentity::new(), 1, prepared, vec![], || false),
        Err(ActivationError::MissingSlot { slot: 0 })
    ));

    let (prepared, id) = one_profile(slot.clone());
    let identity = SnapshotIdentity::new();
    let snapshot = RedactionSnapshot::activate(
        identity.clone(),
        1,
        prepared,
        vec![ExternalLiteralBinding::new(
            slot,
            SecretLiteral::new(b"external".to_vec()).unwrap(),
        )],
        || false,
    )
    .unwrap();
    let foreign = RedactionRef::new(SnapshotIdentity::new(), id.clone(), 1).unwrap();
    assert!(matches!(
        snapshot.profile(&foreign),
        Err(ReferenceError::ForeignSnapshot)
    ));
    let wrong = RedactionRef::new(identity.clone(), id.clone(), 2).unwrap();
    assert!(matches!(
        snapshot.profile(&wrong),
        Err(ReferenceError::VersionMismatch)
    ));
    let exact = RedactionRef::new(identity, id, 1).unwrap();
    let profile = snapshot.profile(&exact).unwrap();
    assert_eq!(profile.reference(), &exact);
    assert_eq!(profile.metrics().match_selection_bytes(4_096), 4_096);
}

#[test]
fn configured_and_snapshot_external_slot_limits_are_enforced() {
    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 1, 1).unwrap();
    let rule = RedactionRuleSpec::new(
        vec![],
        vec![ExternalLiteralSlot::new(), ExternalLiteralSlot::new()],
        vec![],
        RulePayloads::Both,
    );
    let error = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("configured-limit").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![rule],
        )]),
        || false,
    )
    .unwrap_err();
    assert_eq!(error.kind, PrepareErrorKind::InvalidCollection);

    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1024, 1, 1024).unwrap();
    let profiles = (0..5)
        .map(|profile| {
            let slot_count = if profile == 4 { 1 } else { 1024 };
            RedactionProfileSpec::new(
                StableId::new(format!("snapshot-limit-{profile}")).unwrap(),
                TEXT,
                b"X".to_vec(),
                limits,
                vec![RedactionRuleSpec::new(
                    vec![],
                    (0..slot_count)
                        .map(|_| ExternalLiteralSlot::new())
                        .collect(),
                    vec![],
                    RulePayloads::Both,
                )],
            )
        })
        .collect();
    let error = PreparedRedactionSnapshot::prepare(RedactionSnapshotSpec::new(profiles), || false)
        .unwrap_err();
    assert_eq!(error.profile, 4);
    assert_eq!(error.kind, PrepareErrorKind::InvalidCollection);
}

#[test]
fn preparation_and_activation_cancellation_are_closed() {
    let slot = ExternalLiteralSlot::new();
    let (spec, _) = one_profile(slot.clone());
    drop(spec);
    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
    let cancelled = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("cancel").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                vec![b"a".to_vec()],
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || true,
    )
    .unwrap_err();
    assert_eq!(cancelled.kind, PrepareErrorKind::Cancelled);
}

fn prepare_one(
    representation: ProfileRepresentation,
    replacement: &[u8],
    limit: usize,
    rules: Vec<RedactionRuleSpec>,
) -> Result<PreparedRedactionSnapshot, PrepareError> {
    PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("simple").unwrap(),
            representation,
            replacement.to_vec(),
            limits(limit),
            rules,
        )]),
        || false,
    )
}

fn activate_prepared(
    prepared: PreparedRedactionSnapshot,
    bindings: Vec<ExternalLiteralBinding>,
) -> RedactionProfile {
    let identity = SnapshotIdentity::new();
    let snapshot =
        RedactionSnapshot::activate(identity.clone(), 1, prepared, bindings, || false).unwrap();
    snapshot
        .profile(&RedactionRef::new(identity, StableId::new("simple").unwrap(), 1).unwrap())
        .unwrap()
}

fn activate_rules(
    representation: ProfileRepresentation,
    replacement: &[u8],
    limit: usize,
    rules: Vec<RedactionRuleSpec>,
) -> RedactionProfile {
    activate_prepared(
        prepare_one(representation, replacement, limit, rules).unwrap(),
        Vec::new(),
    )
}

fn activate_simple(
    representation: ProfileRepresentation,
    literals: Vec<Vec<u8>>,
    expressions: Vec<String>,
    payloads: RulePayloads,
    replacement: &[u8],
    limit: usize,
) -> RedactionProfile {
    activate_rules(
        representation,
        replacement,
        limit,
        vec![RedactionRuleSpec::new(
            literals,
            vec![],
            expressions,
            payloads,
        )],
    )
}

fn prepare_error(
    representation: ProfileRepresentation,
    replacement: &[u8],
    rules: Vec<RedactionRuleSpec>,
) -> PrepareError {
    prepare_one(representation, replacement, 1024, rules).unwrap_err()
}

fn literal_rule(literal: &[u8], payloads: RulePayloads) -> RedactionRuleSpec {
    RedactionRuleSpec::new(vec![literal.to_vec()], vec![], vec![], payloads)
}

fn expression_rule(expression: &str) -> RedactionRuleSpec {
    RedactionRuleSpec::new(
        vec![],
        vec![],
        vec![expression.to_owned()],
        RulePayloads::Text,
    )
}

fn assert_redacts_http(profile: &RedactionProfile, input: &[u8], expected: &[u8]) {
    let context = TestContext::new();
    let outcome = profile
        .redact_http_body(&context, TestBody::new(&context.brand, input))
        .unwrap();
    assert_eq!(outcome.into_body().bytes(), expected);
    assert_eq!(context.scratch_live.get(), 0);
    assert_eq!(context.output_live.get(), 0);
}

#[test]
fn readable_overlapping_replacement_is_accepted_and_not_rescanned() {
    let profile = activate_rules(
        TEXT,
        b"REDACTED",
        1024,
        vec![RedactionRuleSpec::new(
            vec![b"CREDENTIAL".to_vec()],
            vec![],
            vec!["REDACTED".to_owned()],
            RulePayloads::Text,
        )],
    );
    let context = TestContext::new();
    let outcome = profile
        .redact_http_body(&context, TestBody::new(&context.brand, b"token=CREDENTIAL"))
        .unwrap();
    assert_eq!(outcome.replacements(), 1);
    assert_eq!(outcome.into_body().bytes(), b"token=REDACTED");
}

#[test]
fn empty_replacement_is_allowed_but_zero_width_expressions_are_invalid() {
    let profile = activate_rules(
        TEXT,
        b"",
        1024,
        vec![literal_rule(b"secret", RulePayloads::Both)],
    );
    assert_redacts_http(&profile, b"a secret b", b"a  b");
    for expression in ["^", "$", "a*", "x?"] {
        let error = prepare_error(TEXT, b"X", vec![expression_rule(expression)]);
        assert_eq!(
            error.kind,
            PrepareErrorKind::InvalidExpression,
            "{expression}"
        );
        assert_eq!((error.rule, error.item), (Some(0), Some(0)), "{expression}");
    }
    for expression in ["(?-u)\\bfoo", "foo(?-u)\\B", "(?m)^x"] {
        assert!(
            prepare_one(TEXT, b"X", 1024, vec![expression_rule(expression)]).is_ok(),
            "{expression}"
        );
    }
    // Rules that do not apply to the representation are not checked.
    assert!(
        prepare_one(
            TEXT,
            b"X",
            1024,
            vec![
                literal_rule(b"XY", RulePayloads::Binary),
                literal_rule(b"a", RulePayloads::Text),
            ],
        )
        .is_ok()
    );
}

#[test]
fn overlapping_external_literal_activates_and_redacts_once() {
    let slot = ExternalLiteralSlot::new();
    let prepared = prepare_one(
        TEXT,
        b"[MASKED]",
        1024,
        vec![RedactionRuleSpec::new(
            vec![],
            vec![slot.clone()],
            vec![],
            RulePayloads::Both,
        )],
    )
    .unwrap();
    let profile = activate_prepared(
        prepared,
        vec![ExternalLiteralBinding::new(
            slot,
            SecretLiteral::new(b"secret-MASKED-key".to_vec()).unwrap(),
        )],
    );
    assert_redacts_http(&profile, b"a secret-MASKED-key b", b"a [MASKED] b");
}

#[test]
fn overlapping_original_matches_use_literal_then_expression_precedence() {
    let profile = activate_rules(
        TEXT,
        b"[X]",
        1024,
        vec![
            RedactionRuleSpec::new(
                vec![b"secret".to_vec(), b"ecre".to_vec()],
                vec![],
                vec!["token-[0-9]+".to_owned(), "(?i)bearer [a-w0-9]+".to_owned()],
                RulePayloads::Text,
            ),
            literal_rule(b"-", RulePayloads::Both),
        ],
    );
    // Literals have first priority on the original content, so the expression
    // spanning `token-12` is skipped instead of consuming transformed bytes.
    assert_redacts_http(
        &profile,
        b"secretsecret token-12 Bearer abc token-x -x-",
        b"[X][X] token[X]12 [X] token[X]x [X]x[X]",
    );
    let context = TestContext::new();
    let outcome = profile
        .redact_http_body(
            &context,
            TestBody::new(&context.brand, b"secretsecret token-12 Bearer abc"),
        )
        .unwrap();
    assert_eq!(outcome.replacements(), 4);
    assert_eq!(outcome.class(), PayloadClass::Text);
}

#[test]
fn text_profiles_never_downgrade_invalid_utf8_to_binary() {
    let profile = activate_rules(
        TEXT,
        b"X",
        512,
        vec![
            expression_rule("expression-secret"),
            literal_rule(b"literal-secret", RulePayloads::Both),
        ],
    );
    let context = TestContext::new();
    let text = profile
        .redact_http_body(
            &context,
            TestBody::new(&context.brand, b"expression-secret literal-secret"),
        )
        .unwrap();
    assert_eq!(text.class(), PayloadClass::Text);
    assert_eq!(text.replacements(), 2);
    assert_eq!(text.into_body().bytes(), b"X X");

    let output_calls = context.output_calls.get();
    let error = profile
        .redact_http_body(
            &context,
            TestBody::new(&context.brand, b"expression-secret literal-secret \xff"),
        )
        .unwrap_err();
    assert_eq!(error, RedactionError::InvalidText);
    assert_eq!(context.output_calls.get(), output_calls);
    assert_eq!(context.scratch_live.get(), 0);
}

#[test]
fn cross_segment_utf8_and_literal_matching_are_complete() {
    let profile = activate_simple(
        TEXT,
        vec!["a€b".as_bytes().to_vec()],
        vec![],
        RulePayloads::Text,
        b"X",
        128,
    );
    let context = TestContext::new();
    let body = TestBody::new(&context.brand, "za€by".as_bytes());
    let result = profile.redact_http_body(&context, body).unwrap();
    assert_eq!(result.replacements(), 1);
    assert_eq!(result.class(), PayloadClass::Text);
    assert_eq!(result.into_body().bytes(), b"zXy");
    assert_eq!(context.scratch_live.get(), 0);
}

#[test]
fn sizing_precedes_output_allocation_and_failures_remain_typed() {
    let expanding = activate_simple(
        TEXT,
        vec![b"a".to_vec()],
        vec![],
        RulePayloads::Both,
        b"0123456789",
        16,
    );
    let context = TestContext::new();
    let error = expanding
        .redact_websocket_message(
            &context,
            TestBody::new(&context.brand, b"aaaa"),
            PayloadClass::Text,
        )
        .unwrap_err();
    assert!(matches!(error, RedactionError::PayloadTooLarge { .. }));
    assert_eq!(context.output_calls.get(), 0);
    assert_eq!(context.scratch_live.get(), 0);

    let foreign_context = TestContext::new();
    let foreign_body = TestBody::new(&context.brand, b"a");
    assert_eq!(
        expanding
            .redact_http_body(&foreign_context, foreign_body)
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::ForeignBody)
    );

    let literal = activate_simple(
        TEXT,
        vec![b"a".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    context.fail_scratch.set(true);
    assert_eq!(
        literal
            .redact_http_body(&context, TestBody::new(&context.brand, b"a"))
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::CapacityExhausted)
    );
    assert_eq!(context.output_calls.get(), 0);

    let expression = activate_simple(
        TEXT,
        vec![],
        vec!["token-[0-9]+".to_owned()],
        RulePayloads::Text,
        b"X",
        128,
    );
    context.fail_exact.set(true);
    assert_eq!(
        expression
            .redact_http_body(&context, TestBody::new(&context.brand, b"token-12"))
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::AllocationFailed)
    );
    assert_eq!(context.scratch_live.get(), 0);

    context.fail_output.set(true);
    assert_eq!(
        literal
            .redact_http_body(&context, TestBody::new(&context.brand, b"a"))
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::AllocationFailed)
    );
    assert_eq!(context.scratch_live.get(), 0);
}

#[test]
fn dense_matches_use_bounded_horizon_and_restore_scratch() {
    let profile = activate_simple(
        OPAQUE,
        vec![
            b"a".to_vec(),
            b"aa".to_vec(),
            b"aaa".to_vec(),
            vec![b'b'; 64],
        ],
        vec![],
        RulePayloads::Both,
        b"X",
        64 * 1024,
    );
    assert_eq!(
        profile.metrics().matcher_scratch_bytes(),
        64 * 2 * std::mem::size_of::<usize>()
    );
    assert_eq!(profile.metrics().match_selection_bytes(32 * 1024), 0);
    let context = TestContext::new();
    let input = vec![b'a'; 32 * 1024];
    let result = profile
        .redact_websocket_message(
            &context,
            TestBody::new(&context.brand, &input),
            PayloadClass::Binary,
        )
        .unwrap();
    assert_eq!(result.replacements(), 1);
    assert_eq!(result.into_body().bytes(), b"X");
    assert_eq!(context.scratch_live.get(), 0);
    assert_eq!(context.scratch_calls.get(), 1);
}

#[test]
fn adjacent_matches_wrap_the_interval_ring_without_merging() {
    let profile = activate_simple(
        OPAQUE,
        vec![b"ab".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        4096,
    );
    let context = TestContext::new();
    let input = b"ab".repeat(1000);
    let result = profile
        .redact_websocket_message(
            &context,
            TestBody::new(&context.brand, &input),
            PayloadClass::Binary,
        )
        .unwrap();
    assert_eq!(result.replacements(), 1000);
    assert_eq!(result.into_body().bytes(), vec![b'X'; 1000]);
    assert_eq!(context.scratch_live.get(), 0);
}

#[test]
fn separated_literal_matches_visit_input_segments_linearly() {
    let profile = activate_simple(
        OPAQUE,
        vec![b"x".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        4096,
    );
    let context = TestContext::new();
    let input = b"x.".repeat(64);
    let body = TestBody::segmented(&context.brand, &input, 1);
    let segment_count = body.segments.len();
    let visits = body.visits();
    let result = profile
        .redact_websocket_message(&context, body, PayloadClass::Binary)
        .unwrap();
    assert_eq!(result.replacements(), 64);
    assert_eq!(result.into_body().bytes(), b"X.".repeat(64));
    assert!(
        visits.get() <= 3 * segment_count,
        "visited {} input segments for {segment_count} segments",
        visits.get()
    );

    let text_profile = activate_simple(
        TEXT,
        vec![b"x".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        4096,
    );
    let http_body = TestBody::segmented(&context.brand, &input, 1);
    let http_segment_count = http_body.segments.len();
    let http_visits = http_body.visits();
    let http_result = text_profile.redact_http_body(&context, http_body).unwrap();
    assert_eq!(http_result.replacements(), 64);
    assert_eq!(http_result.into_body().bytes(), b"X.".repeat(64));
    assert!(
        http_visits.get() <= 4 * http_segment_count,
        "visited {} HTTP input segments for {http_segment_count} segments",
        http_visits.get()
    );
}

#[test]
fn segmented_body_traversal_failure_is_propagated() {
    let profile = activate_simple(
        OPAQUE,
        vec![b"x".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let context = TestContext::new();
    let body = TestBody::segmented(&context.brand, b"x.x", 1).fail_at(1);
    assert_eq!(
        profile
            .redact_websocket_message(&context, body, PayloadClass::Binary)
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::CapacityExhausted)
    );
    assert_eq!(context.output_calls.get(), 0);
    assert!(!context.scratch_dirty_on_drop.get());
}

#[test]
fn copy_cursor_failure_releases_reserved_output_and_matcher_scratch() {
    let profile = activate_simple(
        OPAQUE,
        vec![b"x".to_vec(), b"abcdefghij".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let context = TestContext::new();
    let body = TestBody::segmented(&context.brand, b"x.x.x", 1).fail_on_traversal(1, 0);
    assert_eq!(
        profile
            .redact_websocket_message(&context, body, PayloadClass::Binary)
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::CapacityExhausted)
    );
    assert_eq!(context.output_calls.get(), 1);
    assert_eq!(context.output_live.get(), 0);
    assert_eq!(context.scratch_calls.get(), 1);
    assert_eq!(context.scratch_live.get(), 0);
    assert!(!context.scratch_dirty_on_drop.get());
}

#[test]
fn invalid_utf8_does_not_hide_a_later_segment_failure() {
    let profile = activate_simple(
        TEXT,
        vec![b"x".to_vec()],
        vec![],
        RulePayloads::Text,
        b"X",
        128,
    );
    let context = TestContext::new();
    let body = TestBody::segmented(&context.brand, b"\xffx", 1).fail_at(1);
    assert_eq!(
        profile.redact_http_body(&context, body).unwrap_err(),
        RedactionError::Buffer(BufferFailure::CapacityExhausted)
    );
    assert_eq!(context.output_calls.get(), 0);
    assert_eq!(context.scratch_calls.get(), 0);
}

#[test]
fn empty_segments_preserve_overlapping_cross_segment_literal_matches() {
    let profile = activate_simple(
        OPAQUE,
        vec![b"abc".to_vec(), b"bcde".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let context = TestContext::new();
    let body = TestBody::from_segments(
        &context.brand,
        vec![
            b"a".to_vec(),
            vec![],
            b"bc".to_vec(),
            vec![],
            b"de".to_vec(),
            vec![],
            b"f".to_vec(),
        ],
    );
    let segment_count = body.segments.len();
    let visits = body.visits();
    let result = profile
        .redact_websocket_message(&context, body, PayloadClass::Binary)
        .unwrap();
    assert_eq!(result.replacements(), 1);
    assert_eq!(result.into_body().bytes(), b"Xf");
    assert!(visits.get() <= 3 * segment_count);
    assert_eq!(context.scratch_live.get(), 0);
}

#[test]
fn pure_projection_defers_external_resident_state_but_reserves_scratch() {
    let slots: Vec<_> = (0..7).map(|_| ExternalLiteralSlot::new()).collect();
    let limits =
        RedactionLimits::new(1024, 1024, 1024, 1024, false, 7, 64 * 1024, 7 * 64 * 1024).unwrap();
    let id = StableId::new("external-projection").unwrap();
    let prepared = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            id.clone(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                vec![],
                slots,
                vec![],
                RulePayloads::Text,
            )],
        )]),
        || false,
    )
    .unwrap();
    let projection = prepared.profile_projection(&id).unwrap();
    assert_eq!(projection.matcher_resident_bytes(), 0);
    assert_eq!(
        projection.matcher_scratch_bytes(),
        MAX_MATCHER_SCRATCH_BYTES
    );
}

#[test]
fn sparse_authored_projection_is_exact_after_sorting_and_deduplication() {
    let id = StableId::new("exact-projection").unwrap();
    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
    let prepared = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            id.clone(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                ["abc", "a", "abd", "abc", "ab"]
                    .into_iter()
                    .map(|value| value.as_bytes().to_vec())
                    .collect(),
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || false,
    )
    .unwrap();
    let projection = prepared.profile_projection(&id).unwrap();
    let identity = SnapshotIdentity::new();
    let snapshot =
        RedactionSnapshot::activate(identity.clone(), 1, prepared, vec![], || false).unwrap();
    let profile = snapshot
        .profile(&RedactionRef::new(identity, id, 1).unwrap())
        .unwrap();
    assert_eq!(
        projection.matcher_resident_bytes(),
        profile.metrics().compiled_matcher_resident_bytes()
    );
    assert_eq!(
        projection.matcher_scratch_bytes(),
        profile.metrics().matcher_scratch_bytes()
    );
}

#[test]
fn projection_counts_only_rules_applicable_to_the_representation() {
    let rules = || {
        vec![
            literal_rule(b"text-only", RulePayloads::Text),
            literal_rule(b"binary-only", RulePayloads::Binary),
        ]
    };
    let text = prepare_one(TEXT, b"X", 1024, rules()).unwrap();
    let opaque = prepare_one(OPAQUE, b"X", 1024, rules()).unwrap();
    let id = StableId::new("simple").unwrap();
    let text_projection = text.profile_projection(&id).unwrap();
    let opaque_projection = opaque.profile_projection(&id).unwrap();
    assert_eq!(
        text_projection.matcher_scratch_bytes(),
        "text-only".len() * 2 * std::mem::size_of::<usize>()
    );
    assert_eq!(
        opaque_projection.matcher_scratch_bytes(),
        "binary-only".len() * 2 * std::mem::size_of::<usize>()
    );
    assert_eq!(
        text_projection.matcher_resident_bytes(),
        activate_prepared(text, Vec::new())
            .metrics()
            .compiled_matcher_resident_bytes()
    );
    assert_eq!(
        opaque_projection.matcher_resident_bytes(),
        activate_prepared(opaque, Vec::new())
            .metrics()
            .compiled_matcher_resident_bytes()
    );
}

#[test]
fn text_contract_and_authored_hard_bounds_fail_during_preparation() {
    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
    for (replacement, literal) in [(vec![0xff], b"valid".to_vec()), (b"X".to_vec(), vec![0x80])] {
        let error = PreparedRedactionSnapshot::prepare(
            RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
                StableId::new("invalid-text").unwrap(),
                TEXT,
                replacement,
                limits,
                vec![RedactionRuleSpec::new(
                    vec![literal],
                    vec![],
                    vec![],
                    RulePayloads::Text,
                )],
            )]),
            || false,
        )
        .unwrap_err();
        assert_eq!(error.kind, PrepareErrorKind::InvalidLiteral);
    }

    let scratch_error = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("scratch-bound").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                vec![vec![b'a'; MAX_AUTHORED_LITERAL_BYTES + 1]],
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || false,
    )
    .unwrap_err();
    assert_eq!(scratch_error.rule, Some(0));
    assert_eq!(scratch_error.item, Some(0));
    assert_eq!(scratch_error.kind, PrepareErrorKind::InvalidLiteral);

    let literals = (0..500)
        .map(|ordinal| format!("{ordinal:04}{}", "a".repeat(1020)).into_bytes())
        .collect();
    let resident_error = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("resident-bound").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                literals,
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || false,
    )
    .unwrap_err();
    assert_eq!(resident_error.kind, PrepareErrorKind::InvalidLimit);
}

fn assert_boundary_literal_redaction(profile: &RedactionProfile, literal_len: usize) {
    let context = TestContext::new();
    let input = vec![b'a'; literal_len];
    let outcome = profile
        .redact_websocket_message(
            &context,
            TestBody::new(&context.brand, &input),
            PayloadClass::Binary,
        )
        .unwrap();
    assert_eq!(outcome.replacements(), 1);
    assert_eq!(outcome.class(), PayloadClass::Binary);
    assert_eq!(outcome.into_body().bytes(), b"X");
    assert_eq!(context.scratch_calls.get(), 1);
    assert_eq!(context.scratch_live.get(), 0);
    assert_eq!(context.output_live.get(), 0);
}

#[test]
fn authored_single_literal_boundary_matches_scratch_and_redacts() {
    let scratch_supported = MAX_MATCHER_SCRATCH_BYTES / (2 * std::mem::size_of::<usize>());
    assert_eq!(MAX_AUTHORED_LITERAL_BYTES, scratch_supported);
    let authored_id = StableId::new("authored-literal-boundary").unwrap();
    let authored_limits = RedactionLimits::new(
        scratch_supported,
        scratch_supported,
        scratch_supported,
        scratch_supported,
        false,
        1,
        1,
        1,
    )
    .unwrap();
    let authored = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            authored_id.clone(),
            OPAQUE,
            b"X".to_vec(),
            authored_limits,
            vec![RedactionRuleSpec::new(
                vec![vec![b'a'; MAX_AUTHORED_LITERAL_BYTES]],
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || false,
    )
    .unwrap();
    assert_eq!(
        authored
            .profile_projection(&authored_id)
            .unwrap()
            .matcher_scratch_bytes(),
        MAX_MATCHER_SCRATCH_BYTES
    );
    let authored_identity = SnapshotIdentity::new();
    let authored_snapshot =
        RedactionSnapshot::activate(authored_identity.clone(), 1, authored, vec![], || false)
            .unwrap();
    let authored_profile = authored_snapshot
        .profile(&RedactionRef::new(authored_identity, authored_id, 1).unwrap())
        .unwrap();
    assert_boundary_literal_redaction(&authored_profile, MAX_AUTHORED_LITERAL_BYTES);
}

#[test]
fn external_single_literal_boundary_matches_scratch_and_redacts() {
    let scratch_supported = MAX_MATCHER_SCRATCH_BYTES / (2 * std::mem::size_of::<usize>());
    assert_eq!(MAX_EXTERNAL_LITERAL_BYTES, scratch_supported);
    let external_slot = ExternalLiteralSlot::new();
    let external_id = StableId::new("external-literal-boundary").unwrap();
    let external_limits = RedactionLimits::new(
        scratch_supported,
        scratch_supported,
        scratch_supported,
        scratch_supported,
        false,
        1,
        MAX_EXTERNAL_LITERAL_BYTES,
        MAX_EXTERNAL_LITERAL_BYTES,
    )
    .unwrap();
    let external = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            external_id.clone(),
            OPAQUE,
            b"X".to_vec(),
            external_limits,
            vec![RedactionRuleSpec::new(
                vec![],
                vec![external_slot.clone()],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || false,
    )
    .unwrap();
    assert_eq!(
        external
            .profile_projection(&external_id)
            .unwrap()
            .matcher_scratch_bytes(),
        MAX_MATCHER_SCRATCH_BYTES
    );
    let external_literal = SecretLiteral::new(vec![b'a'; MAX_EXTERNAL_LITERAL_BYTES]).unwrap();
    let external_identity = SnapshotIdentity::new();
    let external_snapshot = RedactionSnapshot::activate(
        external_identity.clone(),
        1,
        external,
        vec![ExternalLiteralBinding::new(external_slot, external_literal)],
        || false,
    )
    .unwrap();
    let external_profile = external_snapshot
        .profile(&RedactionRef::new(external_identity, external_id, 1).unwrap())
        .unwrap();
    assert_boundary_literal_redaction(&external_profile, MAX_EXTERNAL_LITERAL_BYTES);
}

#[test]
fn unsupported_regex_and_literal_only_cancellation_fail_closed() {
    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
    let invalid = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("invalid-regex").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                vec![],
                vec![],
                vec!["(?=a)".to_owned()],
                RulePayloads::Text,
            )],
        )]),
        || false,
    )
    .unwrap_err();
    assert_eq!(invalid.kind, PrepareErrorKind::InvalidExpression);

    let calls = Cell::new(0usize);
    let cancelled = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
            StableId::new("literal-cancel").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                vec![b"one".to_vec(), b"two".to_vec()],
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )]),
        || {
            let next = calls.get() + 1;
            calls.set(next);
            next == 4
        },
    )
    .unwrap_err();
    assert_eq!(cancelled.kind, PrepareErrorKind::Cancelled);
}

#[test]
fn hard_limit_boundaries_and_duplicate_profiles_are_closed() {
    assert!(
        RedactionLimits::new(
            1024,
            1024,
            1024,
            1024,
            false,
            MAX_EXTERNAL_SLOTS_PER_PROFILE,
            MAX_EXTERNAL_LITERAL_BYTES,
            MAX_EXTERNAL_LITERAL_BYTES_PER_PROFILE,
        )
        .is_ok()
    );
    assert_eq!(
        RedactionLimits::new(1024, 1024, 1024, 1024, false, 0, 1, 1).unwrap_err(),
        PrepareErrorKind::InvalidLimit
    );
    assert_eq!(
        RedactionLimits::new(
            1024,
            1024,
            1024,
            1024,
            false,
            1,
            MAX_EXTERNAL_LITERAL_BYTES + 1,
            MAX_EXTERNAL_LITERAL_BYTES_PER_PROFILE,
        )
        .unwrap_err(),
        PrepareErrorKind::InvalidLimit
    );
    assert!(matches!(
        SecretLiteral::new(vec![b'a'; MAX_EXTERNAL_LITERAL_BYTES + 1]),
        Err(SecretLiteralError::TooLarge)
    ));
    assert!(JsonBounds::new(MAX_JSON_DEPTH, MAX_JSON_NODES).is_ok());
    for (depth, nodes) in [
        (0, 1),
        (1, 0),
        (MAX_JSON_DEPTH + 1, 1),
        (1, MAX_JSON_NODES + 1),
    ] {
        assert_eq!(
            JsonBounds::new(depth, nodes).unwrap_err(),
            PrepareErrorKind::InvalidLimit
        );
    }

    let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
    let profile = || {
        RedactionProfileSpec::new(
            StableId::new("duplicate").unwrap(),
            TEXT,
            b"X".to_vec(),
            limits,
            vec![RedactionRuleSpec::new(
                vec![b"a".to_vec()],
                vec![],
                vec![],
                RulePayloads::Both,
            )],
        )
    };
    let duplicate = PreparedRedactionSnapshot::prepare(
        RedactionSnapshotSpec::new(vec![profile(), profile()]),
        || false,
    )
    .unwrap_err();
    assert_eq!(duplicate.profile, 1);
    assert_eq!(duplicate.kind, PrepareErrorKind::InvalidCollection);
}

#[test]
fn duplicate_and_foreign_external_slots_reject_before_matcher_build() {
    let slot = ExternalLiteralSlot::new();
    let (prepared, _) = one_profile(slot.clone());
    let duplicate = vec![
        ExternalLiteralBinding::new(slot.clone(), SecretLiteral::new(b"one".to_vec()).unwrap()),
        ExternalLiteralBinding::new(slot, SecretLiteral::new(b"two".to_vec()).unwrap()),
    ];
    assert!(matches!(
        RedactionSnapshot::activate(SnapshotIdentity::new(), 1, prepared, duplicate, || false),
        Err(ActivationError::InvalidSlot)
    ));

    let expected = ExternalLiteralSlot::new();
    let (prepared, _) = one_profile(expected);
    let foreign = ExternalLiteralBinding::new(
        ExternalLiteralSlot::new(),
        SecretLiteral::new(b"foreign".to_vec()).unwrap(),
    );
    assert!(matches!(
        RedactionSnapshot::activate(SnapshotIdentity::new(), 1, prepared, vec![foreign], || {
            false
        }),
        Err(ActivationError::InvalidSlot)
    ));
}

#[test]
fn retained_handle_survives_snapshot_drop_and_rotation_is_exact() {
    let old = activate_simple(
        TEXT,
        vec![b"old".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let new = activate_simple(
        TEXT,
        vec![b"new".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    assert!(!old.same_profile(&new));
    let old_context = TestContext::new();
    let old_result = old
        .redact_http_body(&old_context, TestBody::new(&old_context.brand, b"old new"))
        .unwrap()
        .into_body()
        .bytes();
    let new_context = TestContext::new();
    let new_result = new
        .redact_http_body(&new_context, TestBody::new(&new_context.brand, b"old new"))
        .unwrap()
        .into_body()
        .bytes();
    assert_eq!(old_result, b"X new");
    assert_eq!(new_result, b"old X");
}

#[test]
fn projected_and_activated_metrics_are_checked_and_cancellation_restores_inputs() {
    let slot = ExternalLiteralSlot::new();
    let (prepared, _) = one_profile(slot.clone());
    let projection = prepared
        .profile_projection(&StableId::new("profile").unwrap())
        .unwrap();
    assert!(projection.matcher_resident_bytes() > prepared.compiled_expression_bytes());
    assert!(projection.matcher_resident_bytes() <= MAX_MATCHER_BYTES_PER_PROFILE);
    let result = RedactionSnapshot::activate(
        SnapshotIdentity::new(),
        1,
        prepared,
        vec![ExternalLiteralBinding::new(
            slot,
            SecretLiteral::new(b"external".to_vec()).unwrap(),
        )],
        || true,
    );
    assert!(matches!(result, Err(ActivationError::Cancelled)));
}

#[test]
fn secret_literals_use_exact_live_storage_and_the_drop_wipe_path() {
    let mut literal = SecretLiteral::new(b"sensitive-marker".to_vec()).unwrap();
    assert!(literal.zeroize_for_test());
}

// --- Representation scoping -------------------------------------------------

#[test]
fn fixed_length_representations_reject_length_changing_rules() {
    for representation in [
        ProfileRepresentation::Protobuf,
        ProfileRepresentation::BinaryWebSocket,
        ProfileRepresentation::OpaqueBinary {
            length_changes_safe: false,
        },
    ] {
        let longer = prepare_error(
            representation,
            b"XX",
            vec![literal_rule(b"abc", RulePayloads::Binary)],
        );
        assert_eq!(longer.kind, PrepareErrorKind::UnsafeForRepresentation);
        assert_eq!((longer.rule, longer.item), (Some(0), Some(0)));

        let shorter = prepare_error(
            representation,
            b"XXXX",
            vec![literal_rule(b"abc", RulePayloads::Both)],
        );
        assert_eq!(shorter.kind, PrepareErrorKind::UnsafeForRepresentation);

        let slot = prepare_error(
            representation,
            b"XXX",
            vec![RedactionRuleSpec::new(
                vec![],
                vec![ExternalLiteralSlot::new()],
                vec![],
                RulePayloads::Binary,
            )],
        );
        assert_eq!(slot.kind, PrepareErrorKind::UnsafeForRepresentation);
        assert_eq!((slot.rule, slot.item), (Some(0), None));

        let expression = prepare_error(
            representation,
            b"XXX",
            vec![RedactionRuleSpec::new(
                vec![],
                vec![],
                vec!["abc".to_owned()],
                RulePayloads::Both,
            )],
        );
        assert_eq!(expression.kind, PrepareErrorKind::UnsafeForRepresentation);

        // Text-only rules never apply to a binary representation and are not
        // checked against it; an equal-length byte literal is accepted.
        assert!(
            prepare_one(
                representation,
                b"XXX",
                1024,
                vec![
                    literal_rule(b"abc", RulePayloads::Binary),
                    literal_rule(b"much-longer-text-only", RulePayloads::Text),
                    expression_rule("text-only-[0-9]+"),
                ],
            )
            .is_ok(),
            "{representation:?}"
        );
    }

    // Opaque binary that declares length changes safe accepts them, and
    // external literals, but never expressions.
    let slot = ExternalLiteralSlot::new();
    assert!(
        prepare_one(
            OPAQUE,
            b"X",
            1024,
            vec![
                literal_rule(b"abc", RulePayloads::Binary),
                RedactionRuleSpec::new(vec![], vec![slot], vec![], RulePayloads::Both),
            ],
        )
        .is_ok()
    );
    let expression = prepare_error(
        OPAQUE,
        b"X",
        vec![RedactionRuleSpec::new(
            vec![],
            vec![],
            vec!["abc".to_owned()],
            RulePayloads::Both,
        )],
    );
    assert_eq!(expression.kind, PrepareErrorKind::UnsafeForRepresentation);
}

#[test]
fn fixed_length_substitution_preserves_length_in_place() {
    let profile = activate_rules(
        ProfileRepresentation::Protobuf,
        b"XYZ",
        1024,
        vec![
            literal_rule(b"abc", RulePayloads::Binary),
            literal_rule(b"bcd", RulePayloads::Both),
        ],
    );
    assert_eq!(profile.representation(), ProfileRepresentation::Protobuf);
    let context = TestContext::new();
    let input = b"\x0a\x04abcd\x10\xff\x0a\x03abc";
    let outcome = profile
        .redact_http_body(&context, TestBody::segmented(&context.brand, input, 3))
        .unwrap();
    assert_eq!(outcome.class(), PayloadClass::Binary);
    assert_eq!(outcome.replacements(), 3);
    let output = outcome.into_body().bytes();
    assert_eq!(output.len(), input.len());
    assert_eq!(output, b"\x0a\x04XXYZ\x10\xff\x0a\x03XYZ");
    assert_eq!(context.scratch_calls.get(), 0);
    assert_eq!(context.output_live.get(), 0);

    let again = profile
        .redact_http_body(&context, TestBody::new(&context.brand, &output))
        .unwrap();
    assert_eq!(again.replacements(), 0);
    assert_eq!(again.into_body().bytes(), output);

    let untouched = profile
        .redact_http_body(&context, TestBody::new(&context.brand, b"\x0a\x02ab"))
        .unwrap();
    assert_eq!(untouched.replacements(), 0);
    assert_eq!(untouched.into_body().bytes(), b"\x0a\x02ab");
    assert_eq!(context.output_calls.get(), 1);

    let websocket = activate_rules(
        ProfileRepresentation::BinaryWebSocket,
        b"XYZ",
        1024,
        vec![literal_rule(b"abc", RulePayloads::Binary)],
    );
    let outcome = websocket
        .redact_websocket_message(
            &context,
            TestBody::new(&context.brand, b"\x00abc\x00abc"),
            PayloadClass::Binary,
        )
        .unwrap();
    assert_eq!(outcome.replacements(), 2);
    assert_eq!(outcome.into_body().bytes(), b"\x00XYZ\x00XYZ");
}

#[test]
fn wire_class_and_representation_must_agree() {
    let context = TestContext::new();
    let text = activate_simple(
        TEXT,
        vec![b"a".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let json = activate_simple(
        json_representation(),
        vec![b"a".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let protobuf = activate_rules(
        ProfileRepresentation::Protobuf,
        b"X",
        128,
        vec![literal_rule(b"a", RulePayloads::Binary)],
    );
    let websocket = activate_rules(
        ProfileRepresentation::BinaryWebSocket,
        b"X",
        128,
        vec![literal_rule(b"a", RulePayloads::Binary)],
    );
    let opaque = activate_rules(
        OPAQUE,
        b"X",
        128,
        vec![literal_rule(b"a", RulePayloads::Binary)],
    );

    for (profile, class) in [
        (&text, PayloadClass::Binary),
        (&json, PayloadClass::Binary),
        (&protobuf, PayloadClass::Text),
        (&protobuf, PayloadClass::Binary),
        (&websocket, PayloadClass::Text),
        (&opaque, PayloadClass::Text),
    ] {
        assert_eq!(
            profile
                .redact_websocket_message(&context, TestBody::new(&context.brand, b"a"), class)
                .unwrap_err(),
            RedactionError::RepresentationMismatch,
            "{:?} {class:?}",
            profile.representation()
        );
    }
    for (profile, class) in [
        (&text, PayloadClass::Text),
        (&websocket, PayloadClass::Binary),
        (&opaque, PayloadClass::Binary),
    ] {
        let outcome = profile
            .redact_websocket_message(&context, TestBody::new(&context.brand, b"a"), class)
            .unwrap();
        assert_eq!(outcome.class(), class);
        assert_eq!(outcome.into_body().bytes(), b"X");
    }
    let outcome = json
        .redact_websocket_message(
            &context,
            TestBody::new(&context.brand, b"\"a\""),
            PayloadClass::Text,
        )
        .unwrap();
    assert_eq!(outcome.into_body().bytes(), b"\"X\"");

    assert_eq!(
        websocket
            .redact_http_body(&context, TestBody::new(&context.brand, b"a"))
            .unwrap_err(),
        RedactionError::RepresentationMismatch
    );
    assert_eq!(
        protobuf
            .redact_http_body(&context, TestBody::new(&context.brand, b"a"))
            .unwrap()
            .into_body()
            .bytes(),
        b"X"
    );
    assert_eq!(context.output_live.get(), 0);
    assert_eq!(context.scratch_live.get(), 0);
}

#[test]
fn native_redaction_set_is_keyed_and_checked_by_representation_class() {
    let text = activate_simple(
        TEXT,
        vec![b"a".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let json = activate_simple(
        json_representation(),
        vec![b"a".to_vec()],
        vec![],
        RulePayloads::Both,
        b"X",
        128,
    );
    let set = NativeRedactionSet::new([
        (RepresentationClass::Json, json.clone()),
        (RepresentationClass::Text, text.clone()),
    ])
    .unwrap();
    assert!(
        set.profile(RepresentationClass::Json)
            .unwrap()
            .same_profile(&json)
    );
    assert!(
        set.profile(RepresentationClass::Text)
            .unwrap()
            .same_profile(&text)
    );
    assert!(set.profile(RepresentationClass::Protobuf).is_none());
    assert!(set.profile(RepresentationClass::BinaryWebSocket).is_none());
    assert!(set.profile(RepresentationClass::OpaqueBinary).is_none());
    assert_eq!(
        set.mapped().collect::<Vec<_>>(),
        [RepresentationClass::Json, RepresentationClass::Text]
    );
    assert_eq!(
        set.unmapped().collect::<Vec<_>>(),
        [
            RepresentationClass::Protobuf,
            RepresentationClass::BinaryWebSocket,
            RepresentationClass::OpaqueBinary,
        ]
    );
    assert_eq!(
        set.require([RepresentationClass::Json, RepresentationClass::Text]),
        Ok(())
    );
    assert_eq!(
        set.require([RepresentationClass::Text, RepresentationClass::Protobuf]),
        Err(RepresentationClass::Protobuf)
    );
    let rendered = format!("{set:?}");
    assert!(rendered.contains("protobuf: \"none\""), "{rendered}");
    assert!(
        rendered.contains("binary_websocket: \"none\""),
        "{rendered}"
    );
    assert!(!rendered.contains("json: \"none\""), "{rendered}");

    assert_eq!(
        NativeRedactionSet::new([(RepresentationClass::Protobuf, text.clone())]).unwrap_err(),
        NativeRedactionSetError::ClassMismatch {
            class: RepresentationClass::Protobuf,
        }
    );
    assert_eq!(
        NativeRedactionSet::new([(RepresentationClass::BinaryWebSocket, json.clone())])
            .unwrap_err(),
        NativeRedactionSetError::ClassMismatch {
            class: RepresentationClass::BinaryWebSocket,
        }
    );
    assert_eq!(
        NativeRedactionSet::new([(RepresentationClass::Json, text.clone())]).unwrap_err(),
        NativeRedactionSetError::ClassMismatch {
            class: RepresentationClass::Json,
        }
    );
    assert_eq!(
        NativeRedactionSet::new([
            (RepresentationClass::Text, text.clone()),
            (RepresentationClass::Text, text),
        ])
        .unwrap_err(),
        NativeRedactionSetError::DuplicateClass {
            class: RepresentationClass::Text,
        }
    );
    let empty = NativeRedactionSet::empty();
    assert_eq!(empty.mapped().count(), 0);
    assert_eq!(empty.unmapped().count(), RepresentationClass::ALL.len());
}

// --- JSON string-leaf walker ------------------------------------------------

fn json_profile(
    rules: Vec<RedactionRuleSpec>,
    replacement: &[u8],
    limit: usize,
) -> RedactionProfile {
    activate_rules(json_representation(), replacement, limit, rules)
}

fn json_error(profile: &RedactionProfile, input: &[u8]) -> RedactionError {
    let context = TestContext::new();
    let error = profile
        .redact_http_body(&context, TestBody::new(&context.brand, input))
        .unwrap_err();
    assert_eq!(context.output_calls.get(), 0);
    assert_eq!(context.scratch_live.get(), 0);
    error
}

#[test]
fn json_rules_apply_only_inside_string_values() {
    let profile = json_profile(
        vec![
            literal_rule(b"secret", RulePayloads::Text),
            literal_rule(b"123", RulePayloads::Both),
            expression_rule("token-[0-9]+"),
        ],
        b"X",
        4096,
    );
    let input =
        br#"{ "secret" : "secret", "n": 123, "list": [ "a-token-12", 123, true, null, "123" ],
  "nested": {"secret": {"deep": ["secret token-9"]}, "123": 1.23e5} , "unchanged" : "value" }"#;
    let expected = br#"{ "secret" : "X", "n": 123, "list": [ "a-X", 123, true, null, "X" ],
  "nested": {"secret": {"deep": ["X X"]}, "123": 1.23e5} , "unchanged" : "value" }"#;
    let context = TestContext::new();
    let outcome = profile
        .redact_http_body(&context, TestBody::segmented(&context.brand, input, 5))
        .unwrap();
    assert_eq!(outcome.class(), PayloadClass::Text);
    assert_eq!(outcome.replacements(), 5);
    assert_eq!(outcome.into_body().bytes(), expected);
    assert_eq!(context.scratch_live.get(), 0);
    assert_eq!(context.output_live.get(), 0);
    assert_redacts_http(&profile, input, expected);
}

#[test]
fn json_escaped_and_unicode_strings_are_decoded_matched_and_reescaped() {
    let profile = json_profile(
        vec![
            literal_rule("sécret'q'".as_bytes(), RulePayloads::Text),
            literal_rule("€".as_bytes(), RulePayloads::Both),
            literal_rule(b"A\n", RulePayloads::Text),
            expression_rule("😀+"),
        ],
        "\"<\\R\u{1}>\"".as_bytes(),
        4096,
    );
    let input = concat!(
        r#"["s\u00e9cret\u0027q'", "\u20ac", "\u0041\n", "\ud83d\ude00😀", "#,
        r#""\u0041\u000a", "untouched \u0041 \/ \b", "sécret'q' tail"]"#
    )
    .as_bytes();
    let r = r#"\"<\\R\u0001>\""#;
    let expected =
        format!(r#"["{r}", "{r}", "{r}", "{r}", "{r}", "untouched \u0041 \/ \b", "{r} tail"]"#);
    let context = TestContext::new();
    let outcome = profile
        .redact_http_body(&context, TestBody::new(&context.brand, input))
        .unwrap();
    assert_eq!(outcome.replacements(), 6);
    assert_eq!(outcome.into_body().bytes(), expected.as_bytes());
    assert_redacts_http(&profile, input, expected.as_bytes());
}

#[test]
fn json_without_matches_or_strings_returns_the_original_body() {
    let profile = json_profile(
        vec![literal_rule(b"secret", RulePayloads::Text)],
        b"X",
        4096,
    );
    let context = TestContext::new();
    for input in [
        &br#"{"a": [1, 2, {"b": null}], "c": false}"#[..],
        br#"{"secret": "public", "list": ["\u0073ecre", "sec ret"]}"#,
        b"  42  ",
        b"\"\"",
    ] {
        let body = TestBody::new(&context.brand, input);
        let outcome = profile.redact_http_body(&context, body).unwrap();
        assert_eq!(outcome.replacements(), 0);
        assert_eq!(outcome.into_body().bytes(), input);
        assert_eq!(context.output_calls.get(), 0);
        assert_eq!(context.scratch_live.get(), 0);
    }
}

#[test]
fn json_malformed_payloads_are_typed_and_never_treated_as_text() {
    let profile = json_profile(
        vec![literal_rule(b"secret", RulePayloads::Both)],
        b"X",
        4096,
    );
    for (input, fault) in [
        (&b"secret"[..], JsonFault::Syntax),
        (b"", JsonFault::Syntax),
        (b"{\"secret\": \"secret\"", JsonFault::Syntax),
        (b"{\"a\": \"secret\"} trailing", JsonFault::Syntax),
        (b"[\"secret\",]", JsonFault::Syntax),
        (b"\"\\uD83Dsecret\"", JsonFault::LoneSurrogate),
        (b"\"secret \xff\"", JsonFault::InvalidUtf8),
        (b"{\"k\": \"\xc3\"}", JsonFault::InvalidUtf8),
    ] {
        assert_eq!(
            json_error(&profile, input),
            RedactionError::MalformedJson { fault },
            "{input:?}"
        );
    }
    // Invalid UTF-8 outside strings is a syntax fault, not a text failure.
    assert_eq!(
        json_error(&profile, b"[\"secret\"\xff]"),
        RedactionError::MalformedJson {
            fault: JsonFault::Syntax
        }
    );
}

#[test]
fn json_depth_node_and_byte_bounds_are_exact() {
    let bounded = ProfileRepresentation::Json(JsonBounds::new(3, 9).unwrap());
    let profile = activate_rules(
        bounded,
        b"X",
        32,
        vec![literal_rule(b"secret", RulePayloads::Text)],
    );
    let context = TestContext::new();

    // Depth: three nested containers are allowed, four are not.
    let at_depth = b"[[[\"secret\"]]]";
    let outcome = profile
        .redact_http_body(&context, TestBody::new(&context.brand, at_depth))
        .unwrap();
    assert_eq!(outcome.into_body().bytes(), b"[[[\"X\"]]]");
    assert_eq!(
        json_error(&profile, b"[[[[\"secret\"]]]]"),
        RedactionError::MalformedJson {
            fault: JsonFault::DepthExceeded
        }
    );

    // Nodes: the object, four keys, and four values are exactly nine; nesting
    // one more container makes ten.
    let at_nodes = b"{\"a\":1,\"b\":2,\"c\":3,\"d\":\"secret\"}";
    assert_eq!(at_nodes.len(), 32);
    let outcome = profile
        .redact_http_body(&context, TestBody::new(&context.brand, at_nodes))
        .unwrap();
    assert_eq!(outcome.replacements(), 1);
    assert_eq!(
        json_error(&profile, b"{\"a\":1,\"b\":2,\"c\":3,\"d\":[1]}"),
        RedactionError::MalformedJson {
            fault: JsonFault::NodeCountExceeded
        }
    );

    // Bytes: the input limit is checked before parsing, and expansion past
    // the limit is a typed size failure with no output reservation.
    assert!(matches!(
        json_error(&profile, &[b' '; 33]),
        RedactionError::PayloadTooLarge {
            payload: PayloadKind::DecodedHttpBody,
            limit: 32,
        }
    ));
    let expanding = activate_rules(
        bounded,
        b"0123456789",
        32,
        vec![literal_rule(b"a", RulePayloads::Text)],
    );
    assert!(matches!(
        json_error(&expanding, b"[\"aaaa\"]"),
        RedactionError::PayloadTooLarge {
            payload: PayloadKind::DecodedHttpBody,
            limit: 32,
        }
    ));
    let fits = expanding
        .redact_http_body(&context, TestBody::new(&context.brand, b"[\"aa\", 1]"))
        .unwrap();
    assert_eq!(fits.into_body().bytes(), b"[\"01234567890123456789\", 1]");
}

#[test]
fn json_large_inputs_at_the_bounds_are_walked_completely() {
    let bounds = JsonBounds::new(MAX_JSON_DEPTH, 20_000).unwrap();
    let profile = activate_rules(
        ProfileRepresentation::Json(bounds),
        b"X",
        1 << 20,
        vec![
            literal_rule(b"secret", RulePayloads::Text),
            expression_rule("token-[0-9]+"),
        ],
    );
    let context = TestContext::new();

    // Maximum nesting with a leaf at the bottom.
    let mut deep = Vec::new();
    deep.extend(std::iter::repeat_n(b'[', MAX_JSON_DEPTH));
    deep.extend_from_slice(b"\"secret\"");
    deep.extend(std::iter::repeat_n(b']', MAX_JSON_DEPTH));
    let outcome = profile
        .redact_http_body(&context, TestBody::segmented(&context.brand, &deep, 7))
        .unwrap();
    assert_eq!(outcome.replacements(), 1);
    let output = outcome.into_body().bytes();
    assert_eq!(output.len(), deep.len() - "secret".len() + 1);
    assert_eq!(&output[MAX_JSON_DEPTH..MAX_JSON_DEPTH + 3], b"\"X\"");
    let mut deeper = Vec::new();
    deeper.extend(std::iter::repeat_n(b'[', MAX_JSON_DEPTH + 1));
    deeper.extend_from_slice(b"1");
    deeper.extend(std::iter::repeat_n(b']', MAX_JSON_DEPTH + 1));
    assert_eq!(
        json_error(&profile, &deeper),
        RedactionError::MalformedJson {
            fault: JsonFault::DepthExceeded
        }
    );

    // Exactly the node bound: one array plus 19,999 string values.
    let mut wide = Vec::new();
    wide.push(b'[');
    for index in 0..19_999 {
        if index != 0 {
            wide.push(b',');
        }
        if index % 2 == 0 {
            wide.extend_from_slice(b"\"secret token-1\"");
        } else {
            wide.extend_from_slice(b"\"plain\"");
        }
    }
    wide.push(b']');
    let outcome = profile
        .redact_http_body(&context, TestBody::segmented(&context.brand, &wide, 1024))
        .unwrap();
    assert_eq!(outcome.replacements(), 20_000);
    let output = outcome.into_body().bytes();
    assert_eq!(
        output.len(),
        wide.len() - 10_000 * ("secret token-1".len() - 3)
    );
    let mut wider = wide.clone();
    wider.pop();
    wider.extend_from_slice(b",1]");
    assert_eq!(
        json_error(&profile, &wider),
        RedactionError::MalformedJson {
            fault: JsonFault::NodeCountExceeded
        }
    );
    assert_eq!(context.scratch_live.get(), 0);
    assert_eq!(context.output_live.get(), 0);
    assert_redacts_http(&profile, &wide, &output);
}

#[test]
fn json_walker_charges_scratch_once_and_releases_it_on_failure() {
    let profile = json_profile(
        vec![literal_rule(b"secret", RulePayloads::Text)],
        b"X",
        4096,
    );
    let context = TestContext::new();
    let outcome = profile
        .redact_http_body(
            &context,
            TestBody::new(&context.brand, b"[\"secret\", \"secret\", \"secret\"]"),
        )
        .unwrap();
    assert_eq!(outcome.replacements(), 3);
    assert_eq!(context.scratch_calls.get(), 1);
    assert_eq!(context.scratch_live.get(), 0);
    assert!(!context.scratch_dirty_on_drop.get());

    context.fail_scratch.set(true);
    assert_eq!(
        profile
            .redact_http_body(&context, TestBody::new(&context.brand, b"[\"secret\"]"))
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::CapacityExhausted)
    );
    assert_eq!(context.output_calls.get(), 1);
    assert_eq!(context.output_live.get(), 0);

    context.fail_output.set(true);
    assert_eq!(
        profile
            .redact_http_body(&context, TestBody::new(&context.brand, b"[\"secret\"]"))
            .unwrap_err(),
        RedactionError::Buffer(BufferFailure::AllocationFailed)
    );
    assert_eq!(context.scratch_live.get(), 0);
    assert!(!context.scratch_dirty_on_drop.get());

    let body = TestBody::segmented(&context.brand, b"[\"secret\"]", 1).fail_at(3);
    assert_eq!(
        profile.redact_http_body(&context, body).unwrap_err(),
        RedactionError::Buffer(BufferFailure::CapacityExhausted)
    );
    assert_eq!(context.scratch_live.get(), 0);
    assert_eq!(context.output_live.get(), 0);
}
