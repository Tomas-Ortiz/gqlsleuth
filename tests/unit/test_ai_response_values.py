"""Literal response claims require evidence outside the allowlisted AI context."""

import json

import pytest

from fixtures.ai_response import reference_items, security_answer_fields
from gqlsleuth.ai.context import build_ai_context, serialize_context
from gqlsleuth.ai.models import AISecurityFact
from gqlsleuth.ai.prompt import validate_interpretation
from gqlsleuth.ai.quality import WITHHELD_PROSE, enforce_interpretation_grounding
from gqlsleuth.domain.active import MutationDecision
from gqlsleuth.domain.execution import QueryExecutionStatus
from gqlsleuth.reporting.builder import build_report

RESPONSE_CANARY = "FIXTURE_RESPONSE_ID_927"


@pytest.fixture
def response_context(phase_ten_scan):
    scan, _ = phase_ten_scan(
        """
        type Query { profile(id: ID!): User diagnostics: String deleteAllPastes: String }
        type Mutation { createUser(input: UserInput): User uploadPaste: String }
        input UserInput { id: ID }
        type User { id: ID }
        """,
        execution_data={"profile": {"id": RESPONSE_CANARY}},
    )
    context = build_ai_context(scan)
    states = {
        "createUser": {
            "attempted": True,
            "execution_status": QueryExecutionStatus.SUCCESS,
            "http_status": 200,
            "selected": True,
            "mutation_decision": MutationDecision.EXECUTED,
        },
        "diagnostics": {"execution_status": QueryExecutionStatus.GRAPHQL_ERROR},
        "uploadPaste": {"mutation_decision": MutationDecision.NOT_SELECTED},
    }
    fact = AISecurityFact(
        capability="query_depth", category="security_observation", outcome="accepted", probe_depth=4
    )
    context = context.model_copy(
        update={
            "operations": tuple(
                item.model_copy(update=states.get(item.name, {})) for item in context.operations
            ),
            "counts": {
                **context.counts,
                "query_success": 1,
                "query_graphql_error": 1,
                "mutation_requests": 1,
                "mutation_success": 1,
                "mutation_not_attempted": 1,
            },
            "security_facts": (fact,),
            "metadata": context.metadata.model_copy(
                update={"security_facts_total": 1, "security_facts_included": 1}
            ),
        }
    )
    return scan, context


def check_operation(context, name, text):
    payload = security_answer_fields(context)
    index = next(i for i, operation in enumerate(context.operations) if operation.name == name)
    payload["operation_interpretations"][index]["interpretation"] = text
    original = validate_interpretation(json.dumps(payload), context)
    filtered, warnings, decisions = enforce_interpretation_grounding(original, context)
    return original, filtered, warnings, decisions, index


@pytest.mark.parametrize(
    "text",
    [
        "The response ID was 3.",
        "The returned user ID was 42.",
        "The API response contained the token abc123.",
        "The server returned an email address of admin@example.com.",
        "The server returned user ID: 42.",
        "The mutation returned the token abc123.",
        "The mutation returned an object with ID 17.",
        "An object with ID 17 was persisted.",
        "The response's scalar value was false.",
        "The returned token was 'fixture-token'.",
        "The mutation was classified SUCCESS. The response ID was `3`.",
        "Verify whether access is authorized, and the response ID was 3.",
        "Check whether the response ID was 3, and the returned user ID was 42.",
        "The returned ID, if any, requires manual verification. The response ID was 3.",
        "The response ID was 4.",  # Matches the supplied probe depth, a different fact.
    ],
)
def test_concrete_response_assertions_withhold_only_the_field(response_context, text):
    _, context = response_context
    original, filtered, warnings, decisions, index = check_operation(context, "createUser", text)
    assert warnings == ("unsupported_review_conclusion",)
    assert len(decisions) == 1
    assert (decisions[0].section, decisions[0].index, decisions[0].field) == (
        "operation_interpretations",
        index,
        "interpretation",
    )
    prior = original.operation_interpretations[index]
    retained = filtered.operation_interpretations[index]
    assert retained == prior.model_copy(update={"interpretation": WITHHELD_PROSE})
    assert text not in filtered.model_dump_json()


@pytest.mark.parametrize(
    "name,text",
    [
        ("createUser", "The request returned HTTP 200."),
        ("createUser", "The response status was 200."),
        ("createUser", "The createUser mutation was classified SUCCESS."),
        ("diagnostics", "The diagnostics query returned GRAPHQL_ERROR."),
        ("deleteAllPastes", "The query was skipped because of GQLSleuth's safety controls."),
        ("uploadPaste", "The uploadPaste mutation was NOT_SELECTED."),
        ("createUser", "The schema exposes an id field in the declared input."),
        ("createUser", "The createUser mutation returns a User object according to the schema."),
        ("createUser", "Review the declared role of endpoint_1/mutation/createUser."),
        ("profile", "Two Query requests were attempted."),
        ("createUser", "The response content was not supplied to the AI."),
        ("diagnostics", "The assessment does not confirm the exact data returned by this query."),
        ("createUser", "The returned ID, if any, requires manual verification."),
        ("createUser", "Verify whether the response ID was 3."),
        ("createUser", "The supplied facts do not establish that the response ID was 3."),
        ("createUser", "The operation's schema role warrants manual authorization review."),
        (
            "createUser",
            "The mutation was classified SUCCESS. "
            "Its schema role suggests a review of authorization.",
        ),
        (
            "diagnostics",
            "The cause of the GraphQL error is unknown. "
            "It is unclear whether it was due to authentication.",
        ),
    ],
)
def test_schema_transport_and_calibrated_review_are_retained(response_context, name, text):
    _, context = response_context
    original, filtered, warnings, decisions, _ = check_operation(context, name, text)
    assert filtered == original and not warnings and not decisions


def test_supplied_probe_count_in_summary_is_retained(response_context):
    _, context = response_context
    payload = security_answer_fields(context)
    payload["summary_interpretation"] = {
        "references": reference_items(security_facts=["SF1"]),
        "text": "The bounded probe accepted depth 4.",
    }
    original = validate_interpretation(json.dumps(payload), context)
    assert enforce_interpretation_grounding(original, context) == (original, (), ())


def test_summary_value_is_withheld_without_changing_deterministic_report(response_context):
    scan, context = response_context
    report = build_report(scan)
    assert any(RESPONSE_CANARY.encode() in (item.response_body or b"") for item in report.evidence)
    assert RESPONSE_CANARY not in serialize_context(context)
    payload = security_answer_fields(context)
    payload["summary_interpretation"]["text"] = "The response ID was 3."
    original = validate_interpretation(json.dumps(payload), context)
    filtered, warnings, decisions = enforce_interpretation_grounding(original, context)
    assert filtered.summary_interpretation.text == WITHHELD_PROSE
    assert warnings == ("unsupported_review_conclusion",)
    assert len(decisions) == 1 and decisions[0].section == "summary_interpretation"
    assert filtered.operation_interpretations == original.operation_interpretations
    assert build_report(scan, generated_at=report.generated_at) == report
