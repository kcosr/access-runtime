//! Executes the shared ACL and cursor corpora through the production evaluator.

use std::net::{IpAddr, Ipv4Addr};

use http_access_conformance::{
    AclEvaluationCase, AclEvaluationOutcome, CursorScenarioCase, CursorScenarioOutcome,
    FixtureAclError, FixtureAclProvenance, FixtureCursorError, FixtureCursorSnapshot,
    FixtureEffectivePolicy, FixturePolicyDecision, FixtureProviderDisposition,
    FixtureReasonCategory, load_acl_evaluation_suite, load_cursor_scenario_suite,
};
use http_access_policy_acl::{
    AclError, DefaultDecision, EvaluationInput, MatchedEffects, PolicyEvaluation, ProductActionRef,
    ProviderDisposition, Rule, RulePredicates, TrafficPolicySnapshot,
};
use http_access_types::{
    BodyFraming, BodyMetadata, BodyObservation, BodyRepresentation, DecisionProvenance,
    DecisionReasonCategory, EffectivePolicy, HttpMethod, HttpVersion, IngressMode,
    InterceptedRequestFacts, PolicyGeneration, PolicyHeaderFacts, SnapshotIdentity, StableId,
};

#[derive(Clone)]
struct FixtureEffect(String);

struct FixtureInput {
    facts: InterceptedRequestFacts,
    header_facts: PolicyHeaderFacts,
    revision: u64,
}

impl FixtureInput {
    fn new(revision: u64) -> Self {
        Self {
            facts: InterceptedRequestFacts::new(
                IngressMode::ExplicitHttps,
                HttpVersion::Http11,
                HttpMethod::new("GET").unwrap(),
                http_access_url::canonicalize_http_url("https://fixture.test/request").unwrap(),
                Vec::new(),
                BodyMetadata::new(BodyFraming::None),
                None,
            )
            .unwrap(),
            header_facts: PolicyHeaderFacts::new(Vec::new(), Vec::new()).unwrap(),
            revision,
        }
    }

    fn evaluation(&self) -> EvaluationInput<'_> {
        EvaluationInput::new(
            &self.facts,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19))),
            &self.header_facts,
            self.revision,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &access_identity::IdentityContext::Disabled,
            None,
            None,
            false,
        )
        .unwrap()
    }
}

fn stable_id(value: &str) -> StableId {
    StableId::new(value.to_owned()).unwrap()
}

fn default_decision(value: FixturePolicyDecision) -> DefaultDecision {
    match value {
        FixturePolicyDecision::Allow => DefaultDecision::Allow,
        FixturePolicyDecision::Deny => DefaultDecision::Deny,
        FixturePolicyDecision::Delegate => panic!("fixture default cannot delegate"),
    }
}

fn predicates(matches: bool) -> RulePredicates {
    if matches {
        RulePredicates::any()
    } else {
        RulePredicates::new(
            Vec::new(),
            vec![HttpMethod::new("POST").unwrap()],
            Vec::new(),
            Vec::new(),
            None,
            None,
        )
        .unwrap()
    }
}

fn fixture_rule(
    rule_id: &str,
    decision: FixturePolicyDecision,
    identity: &SnapshotIdentity,
    matches: bool,
) -> Rule<FixtureEffect> {
    match decision {
        FixturePolicyDecision::Allow => Rule::allow(
            stable_id(rule_id),
            predicates(matches),
            FixtureEffect(rule_id.to_owned()),
        ),
        FixturePolicyDecision::Deny => Rule::deny(stable_id(rule_id), predicates(matches)),
        FixturePolicyDecision::Delegate => Rule::delegate(
            stable_id(rule_id),
            predicates(matches),
            ProductActionRef::new(identity, stable_id(rule_id)),
            FixtureEffect(rule_id.to_owned()),
        ),
    }
}

fn fixture_snapshot(
    fixture: &FixtureCursorSnapshot,
    identity: SnapshotIdentity,
    matching_ordinals: &[u32],
) -> TrafficPolicySnapshot<FixtureEffect> {
    let rules = fixture
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            assert_eq!(rule.ordinal, u32::try_from(index).unwrap());
            fixture_rule(
                &rule.rule_id,
                rule.decision,
                &identity,
                matching_ordinals.binary_search(&rule.ordinal).is_ok(),
            )
        })
        .collect();
    TrafficPolicySnapshot::new(
        PolicyGeneration::new(fixture.policy_generation).unwrap(),
        identity,
        default_decision(fixture.default),
        Vec::new(),
        rules,
    )
    .unwrap()
}

fn fixture_effective_policy(value: &EffectivePolicy) -> FixtureEffectivePolicy {
    match value {
        EffectivePolicy::Default => FixtureEffectivePolicy::Default,
        EffectivePolicy::Rule { id, ordinal } => FixtureEffectivePolicy::Rule {
            rule_id: id.as_str().to_owned(),
            ordinal: *ordinal,
        },
    }
}

fn fixture_reason_category(value: DecisionReasonCategory) -> FixtureReasonCategory {
    match value {
        DecisionReasonCategory::Policy => FixtureReasonCategory::Policy,
        DecisionReasonCategory::Provider => FixtureReasonCategory::Provider,
        other => panic!("unexpected ACL reason category: {other:?}"),
    }
}

fn fixture_provenance(value: &DecisionProvenance) -> FixtureAclProvenance {
    FixtureAclProvenance {
        policy_generation: value.generation().get(),
        effective_policy: fixture_effective_policy(value.effective_policy()),
        reason_category: fixture_reason_category(value.reason().category()),
        reason_code: value.reason().code(),
    }
}

fn fixture_acl_error(value: AclError) -> FixtureAclError {
    match value {
        AclError::ForeignSnapshot => FixtureAclError::ForeignSnapshot,
        AclError::InputBindingMismatch => FixtureAclError::InputBindingMismatch,
        other => panic!("unexpected ACL corpus error: {other:?}"),
    }
}

fn terminal_acl(evaluation: PolicyEvaluation<FixtureEffect>) -> AclEvaluationOutcome {
    match evaluation {
        PolicyEvaluation::Deny { provenance } => AclEvaluationOutcome::Terminal {
            decision: FixturePolicyDecision::Deny,
            released_effect_rule_id: None,
            provenance: fixture_provenance(&provenance),
        },
        PolicyEvaluation::Allow {
            provenance,
            effects,
        } => AclEvaluationOutcome::Terminal {
            decision: FixturePolicyDecision::Allow,
            released_effect_rule_id: match effects {
                MatchedEffects::Empty => None,
                MatchedEffects::Rule(effect) => Some(effect.0),
            },
            provenance: fixture_provenance(&provenance),
        },
        PolicyEvaluation::Delegate(delegated) => {
            let FixtureEffectivePolicy::Rule { rule_id, ordinal } =
                fixture_effective_policy(delegated.provenance().effective_policy())
            else {
                panic!("delegate provenance must identify a rule")
            };
            AclEvaluationOutcome::Delegate {
                rule_id,
                ordinal,
                provenance: fixture_provenance(delegated.provenance()),
            }
        }
    }
}

fn provider_disposition(value: FixtureProviderDisposition) -> ProviderDisposition {
    match value {
        FixtureProviderDisposition::Allow => ProviderDisposition::Allow,
        FixtureProviderDisposition::Deny => ProviderDisposition::Deny,
        FixtureProviderDisposition::Pass => ProviderDisposition::Pass,
    }
}

fn execute_acl_case(case: &AclEvaluationCase) -> AclEvaluationOutcome {
    let identity = SnapshotIdentity::new();
    let snapshot = fixture_snapshot(
        &case.snapshot,
        identity.clone(),
        &case.matching_rule_ordinals,
    );
    let original_input = FixtureInput::new(1);
    let changed_input = FixtureInput::new(2);
    let mut evaluation = snapshot.evaluate(&original_input.evaluation()).unwrap();
    let mut provider_steps = case.provider_steps.iter();

    loop {
        let PolicyEvaluation::Delegate(delegated) = evaluation else {
            assert!(
                provider_steps.next().is_none(),
                "{} has excess provider steps",
                case.id
            );
            return terminal_acl(evaluation);
        };
        let Some(step) = provider_steps.next() else {
            return terminal_acl(PolicyEvaluation::Delegate(delegated));
        };
        let EffectivePolicy::Rule { id, ordinal } = delegated.provenance().effective_policy()
        else {
            panic!("{} active delegate lacks rule provenance", case.id)
        };
        assert_eq!(*ordinal, step.rule_ordinal, "{} provider ordinal", case.id);
        assert_eq!(
            id.as_str(),
            case.snapshot.rules[usize::try_from(step.rule_ordinal).unwrap()].rule_id,
            "{} provider rule id",
            case.id
        );
        let input = if step.request_binding == case.request_binding {
            original_input.evaluation()
        } else {
            changed_input.evaluation()
        };
        let resolved = if step.snapshot_identity == case.snapshot.identity {
            snapshot.resolve_delegate(delegated, provider_disposition(step.disposition), &input)
        } else {
            let foreign = fixture_snapshot(
                &case.snapshot,
                SnapshotIdentity::new(),
                &case.matching_rule_ordinals,
            );
            foreign.resolve_delegate(delegated, provider_disposition(step.disposition), &input)
        };
        match resolved {
            Ok(next) => evaluation = next,
            Err(error) => {
                assert!(
                    provider_steps.next().is_none(),
                    "{} has steps after rejection",
                    case.id
                );
                return AclEvaluationOutcome::Rejected {
                    error: fixture_acl_error(error),
                };
            }
        }
    }
}

#[test]
fn acl_evaluation_corpus_executes_through_the_production_evaluator() {
    for case in load_acl_evaluation_suite().unwrap().into_cases() {
        assert_eq!(execute_acl_case(&case), case.expected, "{}", case.id);
    }
}

fn source_cursor(
    case: &CursorScenarioCase,
    identity: SnapshotIdentity,
    input: &EvaluationInput<'_>,
) -> http_access_policy_acl::DelegateMatch<FixtureEffect> {
    let next = usize::try_from(case.cursor.next_ordinal).unwrap();
    assert!(next > 0, "{} cursor cannot precede its delegate", case.id);
    let rules = (0..next)
        .map(|index| {
            if index + 1 == next {
                fixture_rule(
                    "cursor-source-delegate",
                    FixturePolicyDecision::Delegate,
                    &identity,
                    true,
                )
            } else {
                fixture_rule(
                    &format!("cursor-source-skip-{index}"),
                    FixturePolicyDecision::Deny,
                    &identity,
                    false,
                )
            }
        })
        .collect();
    let source = TrafficPolicySnapshot::new(
        PolicyGeneration::new(case.cursor.policy_generation).unwrap(),
        identity,
        DefaultDecision::Deny,
        Vec::new(),
        rules,
    )
    .unwrap();
    let PolicyEvaluation::Delegate(delegated) = source.evaluate(input).unwrap() else {
        panic!("{} source cursor did not delegate", case.id)
    };
    delegated
}

fn fixture_cursor_error(value: AclError) -> FixtureCursorError {
    match value {
        AclError::ForeignSnapshot => FixtureCursorError::ForeignSnapshot,
        AclError::GenerationMismatch => FixtureCursorError::GenerationMismatch,
        other => panic!("unexpected cursor corpus error: {other:?}"),
    }
}

fn execute_cursor_case(case: &CursorScenarioCase) -> CursorScenarioOutcome {
    assert_eq!(case.resume.snapshot_identity, case.snapshot.identity);
    assert_eq!(
        case.resume.policy_generation,
        case.snapshot.policy_generation
    );
    let cursor_identity = SnapshotIdentity::new();
    let selected_identity = if case.cursor.snapshot_identity == case.snapshot.identity {
        cursor_identity.clone()
    } else {
        SnapshotIdentity::new()
    };
    let input = FixtureInput::new(1);
    let evaluation = input.evaluation();
    let delegated = source_cursor(case, cursor_identity, &evaluation);
    let selected = fixture_snapshot(
        &case.snapshot,
        selected_identity,
        &case.resume.matching_rule_ordinals,
    );
    match selected.resolve_delegate(delegated, ProviderDisposition::Pass, &evaluation) {
        Err(error) => CursorScenarioOutcome::Rejected {
            error: fixture_cursor_error(error),
        },
        Ok(PolicyEvaluation::Deny { provenance }) => CursorScenarioOutcome::Terminal {
            decision: FixturePolicyDecision::Deny,
            effective_policy: fixture_effective_policy(provenance.effective_policy()),
        },
        Ok(PolicyEvaluation::Allow { provenance, .. }) => CursorScenarioOutcome::Terminal {
            decision: FixturePolicyDecision::Allow,
            effective_policy: fixture_effective_policy(provenance.effective_policy()),
        },
        Ok(PolicyEvaluation::Delegate(delegated)) => {
            let FixtureEffectivePolicy::Rule { rule_id, ordinal } =
                fixture_effective_policy(delegated.provenance().effective_policy())
            else {
                panic!("{} resumed delegate lacks rule provenance", case.id)
            };
            CursorScenarioOutcome::Delegate { rule_id, ordinal }
        }
    }
}

#[test]
fn cursor_corpus_executes_through_generation_bound_production_cursors() {
    for case in load_cursor_scenario_suite().unwrap().into_cases() {
        assert_eq!(execute_cursor_case(&case), case.expected, "{}", case.id);
    }
}
