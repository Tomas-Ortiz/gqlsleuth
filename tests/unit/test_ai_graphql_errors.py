"""Equivalent GraphQL error wording has the same bounded causal-grounding rules."""

import json

import httpx
import pytest

from fixtures.ai_response import reference_items, security_answer_fields, set_operations
from gqlsleuth.ai.context import build_ai_context
from gqlsleuth.ai.models import AISecurityFact
from gqlsleuth.ai.prompt import collect_interpretation_quality_warnings, validate_interpretation
from gqlsleuth.ai.quality import WITHHELD_PROSE, enforce_interpretation_grounding
from gqlsleuth.application.safe_execution import execute_generated_queries
from gqlsleuth.domain.active import MutationDecision
from gqlsleuth.domain.execution import QueryExecutionStatus
from gqlsleuth.domain.models import ScanMode
from gqlsleuth.infrastructure.http import HttpClient


@pytest.fixture
def context(phase_ten_scan):
    safe, _ = phase_ten_scan("type Query { profile: String }", mode=ScanMode.SAFE)
    with HttpClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"errors": [{"message": "Fake error"}]})
        )
    ) as client:
        return build_ai_context(execute_generated_queries(safe.query_generation, client=client))


def response(context, text):
    payload = security_answer_fields(context)
    set_operations(
        payload, [{"operation": context.operations[0].operation, "interpretation": text}]
    )
    return json.dumps(payload)


@pytest.mark.parametrize(
    "outcome",
    [
        "GraphQL error",
        "GraphQL errors",
        "A GraphQL error",
        "The GraphQL error",
        "The GraphQL errors",
        "The operation returned a GraphQL error",
        "The operation returned GraphQL errors",
        "GRAPHQL_ERROR",
    ],
)
@pytest.mark.parametrize("link", [" may indicate", ". This could reflect"])
def test_singular_plural_same_and_adjacent_sentence_cause_rejected(context, outcome, link):
    text = outcome + link + " a misconfiguration."
    typed = validate_interpretation(response(context, text), context)
    warnings = collect_interpretation_quality_warnings(typed, context)
    assert "unsupported_outcome_inference" in warnings


@pytest.mark.parametrize(
    "claim",
    [
        "may indicate a misconfiguration",
        "might indicate data exposure",
        "could indicate data exposure",
        "suggest an authorization weakness",
        "may suggest an authentication weakness",
        "could suggest missing validation",
        "may reflect insufficient input validation",
        "could reflect rate limiting",
        "possibly indicate an access-control weakness",
        "potentially indicate security-control enforcement",
        "may indicate a vulnerability",
        "may indicate a confirmed security risk",
        "may not indicate actual security issues but could suggest misconfigurations "
        "or internal data exposure",
    ],
)
def test_speculation_does_not_authorize_error_cause_or_risk(context, claim):
    typed = validate_interpretation(response(context, "The GraphQL errors " + claim + "."), context)
    warnings = collect_interpretation_quality_warnings(typed, context)
    assert "unsupported_outcome_inference" in warnings


@pytest.mark.parametrize(
    "text",
    [
        "The GraphQL errors do not establish their underlying cause.",
        "Manual review is needed to determine the cause of the GraphQL errors.",
        "The supplied facts are insufficient to determine whether authorization was involved.",
        "The GraphQL errors do not establish whether input validation affected the request.",
        "The cause of the observed GraphQL errors remains undetermined.",
        "The operation returned GraphQL errors. Their cause cannot be determined "
        "from the supplied facts.",
        "The GraphQL errors do not establish whether authorization controls were involved.",
        "The supplied facts are insufficient to determine whether the GraphQL errors "
        "relate to input validation.",
    ],
)
def test_calibrated_error_scope_preserves_exact_prose(context, text):
    result = validate_interpretation(response(context, text), context)
    assert result.operation_interpretations[0].interpretation == text


@pytest.mark.parametrize("outcome", ["GraphQL error", "GraphQL errors"])
def test_matching_explicit_control_preserves_existing_scoped_support(context, outcome):
    fact = AISecurityFact(
        security_fact_ref="SF999",
        capability="query_depth",
        category="security_observation",
        outcome="rejected",
        control_observed=True,
    )
    context = context.model_copy(update={"security_facts": (fact,)})
    payload = security_answer_fields(context)
    payload["summary_interpretation"] = {
        "references": reference_items(security_facts=[fact.security_fact_ref]),
        "text": f"The {outcome} indicates depth protection for this bounded probe only.",
    }
    assert validate_interpretation(json.dumps(payload), context)
    payload["summary_interpretation"]["text"] = (
        f"The {outcome} indicates an authorization weakness."
    )
    typed = validate_interpretation(json.dumps(payload), context)
    warnings = collect_interpretation_quality_warnings(typed, context)
    assert "unsupported_outcome_inference" in warnings


@pytest.fixture(params=["query", "mutation"])
def causal_context(phase_ten_scan, request):
    safe, _ = phase_ten_scan("type Query { profile: String } type Mutation { update: String }")
    context = build_ai_context(safe)
    operation = next(item for item in context.operations if item.kind == request.param)
    outcome = {
        "execution_status": QueryExecutionStatus.GRAPHQL_ERROR,
        "attempted": True,
        "http_status": 200,
    }
    if operation.kind == "mutation":
        outcome.update(selected=True, mutation_decision=MutationDecision.EXECUTED)
    operation = operation.model_copy(update=outcome)
    return context.model_copy(
        update={
            "operations": tuple(
                operation if o.kind == operation.kind else o for o in context.operations
            )
        }
    ), operation.operation


@pytest.mark.parametrize(
    "field,text,code",
    [
        (
            "interpretation",
            "The {kind} returned a GraphQL error. Its cause remains undetermined.",
            None,
        ),
        (
            "manual_follow_up",
            "Verify whether the GraphQL error was caused by input validation.",
            None,
        ),
        ("manual_follow_up", "Check whether the GraphQL error was due to authentication.", None),
        (
            "interpretation",
            "The cause of the GraphQL error is unknown. "
            "It is unclear whether it was due to authentication.",
            None,
        ),
        (
            "interpretation",
            "If the GraphQL error was caused by input validation, "
            "that explanation remains unverified.",
            None,
        ),
        (
            "interpretation",
            "The GraphQL error was caused by input validation.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error was due to rate limiting.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error was caused by authentication.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error was caused by authorization.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error proves authentication is enforced.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error proves authorization is enforced.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error demonstrates an exploitable vulnerability.",
            "unsupported_outcome_inference",
        ),
        (
            "manual_follow_up",
            "Verify whether the GraphQL error was caused by input validation, "
            "and note that it proves authentication is enforced.",
            "unsupported_outcome_inference",
        ),
        (
            "interpretation",
            "The GraphQL error has an unknown cause. "
            "It is unclear whether it was due to authentication. "
            "That error proves that authorization is enforced.",
            "unsupported_outcome_inference",
        ),
        ("interpretation", "The operation succeeded.", "unsupported_execution_claim"),
        ("interpretation", "The operation did not execute.", "unsupported_execution_claim"),
    ],
)
def test_causal_uncertainty_through_withholding(causal_context, field, text, code):
    context, reference = causal_context
    payload = security_answer_fields(context)
    index = next(
        i
        for i, item in enumerate(payload["operation_interpretations"])
        if item["operation"] == reference
    )
    payload["operation_interpretations"][index][field] = text.format(kind=reference.split("/")[1])
    typed = validate_interpretation(json.dumps(payload), context)
    filtered, warnings, decisions = enforce_interpretation_grounding(typed, context)
    if code is None:
        assert filtered == typed and not warnings and not decisions
    else:
        assert getattr(filtered.operation_interpretations[index], field) == WITHHELD_PROSE
        assert len(decisions) == 1 and code in warnings
        decision = decisions[0]
        assert (decision.section, decision.index, decision.field) == (
            "operation_interpretations",
            index,
            field,
        )
        assert code in decision.rule_codes
        sibling = "manual_follow_up" if field == "interpretation" else "interpretation"
        assert getattr(filtered.operation_interpretations[index], sibling) == getattr(
            typed.operation_interpretations[index], sibling
        )


@pytest.mark.parametrize("independent_claim", [False, True])
def test_causal_uncertainty_in_summary(causal_context, independent_claim):
    context, reference = causal_context
    text = (
        "The cause of the GraphQL error is unknown. "
        "It is unclear whether it was due to authentication."
    )
    if independent_claim:
        text += " The GraphQL error was caused by authorization."
    payload = security_answer_fields(context)
    payload["summary_interpretation"] = {"references": reference_items([reference]), "text": text}
    typed = validate_interpretation(json.dumps(payload), context)
    filtered, warnings, decisions = enforce_interpretation_grounding(typed, context)
    assert filtered.summary_interpretation.text == (WITHHELD_PROSE if independent_claim else text)
    assert bool(decisions) is independent_claim
    if independent_claim:
        assert "unsupported_outcome_inference" in warnings
    else:
        assert not warnings
    assert filtered.operation_interpretations == typed.operation_interpretations


@pytest.mark.parametrize(
    "claim", ["The operation returned sensitive data.", "The operation persisted changes."]
)
def test_success_still_does_not_support_runtime_content_or_persistence(causal_context, claim):
    context, reference = causal_context
    context = context.model_copy(
        update={
            "operations": tuple(
                item.model_copy(update={"execution_status": QueryExecutionStatus.SUCCESS})
                if item.operation == reference
                else item
                for item in context.operations
            )
        }
    )
    payload = security_answer_fields(context)
    set_operations(payload, [{"operation": reference, "interpretation": claim}])
    typed = validate_interpretation(json.dumps(payload), context)
    filtered, warnings, decisions = enforce_interpretation_grounding(typed, context)
    assert filtered.operation_interpretations[0].interpretation == WITHHELD_PROSE
    assert "unsupported_review_conclusion" in warnings and len(decisions) == 1
