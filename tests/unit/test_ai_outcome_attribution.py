"""Separate execution outcomes from schema review and scanner-side decisions."""

import json

import pytest

from fixtures.ai_response import reference_items, security_answer_fields
from gqlsleuth.ai.context import build_ai_context
from gqlsleuth.ai.models import AISecurityFact
from gqlsleuth.ai.prompt import validate_interpretation
from gqlsleuth.ai.quality import WITHHELD_PROSE, enforce_interpretation_grounding
from gqlsleuth.domain.active import MutationDecision
from gqlsleuth.domain.execution import QueryExecutionStatus as Status


@pytest.fixture
def context(phase_ten_scan):
    safe, _ = phase_ten_scan("""
        type Query {
            systemDiagnostics: String systemDebug: DebugInfo deleteAllPastes: String users: [User]
        }
        type Mutation {
            login: String createUser: User uploadPaste(ownerId: ID): String deleteUser: String
        }
        type DebugInfo { warnings: [String] }
        type User { id: ID }
        """)
    projected = build_ai_context(safe)
    statuses = {
        "systemDiagnostics": Status.GRAPHQL_ERROR,
        "systemDebug": Status.SUCCESS,
        "users": Status.SUCCESS,
        "deleteAllPastes": Status.SKIPPED_SAFETY,
        "login": Status.GRAPHQL_ERROR,
        "createUser": Status.SUCCESS,
        "uploadPaste": None,
        "deleteUser": None,
    }
    operations = []
    for item in projected.operations:
        status = statuses[item.name]
        attempted = status in {Status.GRAPHQL_ERROR, Status.SUCCESS}
        update = {"execution_status": status, "attempted": attempted}
        update["http_status"] = 200 if attempted else None
        if item.kind == "mutation":
            update["selected"] = attempted
            update["mutation_decision"] = (
                MutationDecision.EXECUTED if attempted else MutationDecision.NOT_SELECTED
            )
            if item.name == "deleteUser":
                update["mutation_decision"] = MutationDecision.BLOCKED_SAFETY
        operations.append(item.model_copy(update=update))
    counts = dict(projected.counts)
    for kind in ("query", "mutation"):
        scoped = tuple(item for item in operations if item.kind == kind)
        counts[f"{kind}_requests"] = sum(item.attempted for item in scoped)
        for status in Status:
            counts[f"{kind}_{status.value}"] = sum(
                item.execution_status == status for item in scoped
            )
    counts["mutation_not_attempted"] = 2
    fact = AISecurityFact(
        security_fact_ref="SF1",
        endpoint="endpoint_1",
        kind="mutation",
        name="login",
        capability="structural_review",
        category="review_candidate",
    )
    return projected.model_copy(
        update={
            "operations": tuple(operations),
            "counts": counts,
            "security_facts": (fact,),
            "metadata": projected.metadata.model_copy(
                update={"security_facts_total": 1, "security_facts_included": 1}
            ),
        }
    )


@pytest.mark.parametrize(
    "name,observation",
    [
        ("login", "The login mutation returned a GraphQL error."),
        ("createUser", "The createUser mutation was classified SUCCESS."),
        ("deleteAllPastes", "The query was skipped for safety."),
        ("uploadPaste", "The mutation was NOT_SELECTED."),
    ],
)
@pytest.mark.parametrize("separator", [" ", " but "])
def test_schema_review_survives_beside_ordinary_outcomes(context, name, observation, separator):
    role = "Its schema role suggests a review of authorization."
    if separator == " but ":
        observation, role = observation.removesuffix(".") + ",", role[0].lower() + role[1:]
    typed, result, decisions, _ = operation_result(context, name, observation + separator + role)
    assert result == typed and not decisions


@pytest.mark.parametrize(
    "name,text,code",
    [
        (
            "systemDiagnostics",
            "The systemDiagnostics query returned a GraphQL error, but its cause remains unknown.",
            None,
        ),
        (
            "login",
            "The cause of the GraphQL error is unknown. "
            "It is unclear whether it was due to authentication.",
            None,
        ),
        (
            "createUser",
            "The createUser mutation was classified SUCCESS. "
            "This does not establish that changes persisted.",
            None,
        ),
        (
            "systemDebug",
            "The systemDebug query succeeded. Its name suggests a debugging role worth reviewing.",
            None,
        ),
        ("deleteAllPastes", "The query was skipped because of GQLSleuth's safety controls.", None),
        (
            "createUser",
            "The createUser mutation was classified SUCCESS. "
            "This merits manual review because its schema role relates to authorization.",
            None,
        ),
        (
            "createUser",
            "The createUser mutation was classified SUCCESS. "
            "This merits manual review because authorization remains unverified.",
            None,
        ),
        (
            "createUser",
            "The createUser mutation was classified SUCCESS. "
            "Its schema role suggests a review of authorization, "
            "and note that SUCCESS proves unauthorized access.",
            "unsupported_outcome_inference",
        ),
        (
            "createUser",
            "The SUCCESS classification proves unauthorized access, "
            "but its schema role suggests a review of authorization.",
            "unsupported_outcome_inference",
        ),
        (
            "createUser",
            "The createUser mutation was classified SUCCESS. "
            "Its schema role suggests a review of authorization. This proves unauthorized access.",
            "unsupported_outcome_inference",
        ),
        (
            "login",
            "The GraphQL error does not establish its cause, "
            "but it proves authentication is enforced.",
            "unsupported_outcome_inference",
        ),
        (
            "login",
            "The GraphQL error proves authentication is enforced.",
            "unsupported_outcome_inference",
        ),
        (
            "createUser",
            "The SUCCESS classification proves unauthorized access.",
            "unsupported_outcome_inference",
        ),
        (
            "createUser",
            "The mutation returned user data with ID 3.",
            "unsupported_review_conclusion",
        ),
        (
            "deleteAllPastes",
            "The query was skipped because the server enforced authorization.",
            "unsupported_outcome_inference",
        ),
        (
            "systemDebug",
            "The query was skipped because of GQLSleuth's safety controls.",
            "unsupported_execution_claim",
        ),
        (
            "systemDebug",
            "The systemDebug query accepts arguments.",
            "unsupported_review_conclusion",
        ),
        (
            "systemDiagnostics",
            "The systemDiagnostics query was confirmed to execute "
            "arbitrary operating-system commands.",
            "unsupported_review_conclusion",
        ),
        (
            "systemDiagnostics",
            "The systemDiagnostics query provides access to sensitive system information.",
            "unsupported_review_conclusion",
        ),
        (
            "systemDebug",
            "The systemDebug query returns null data, suggesting no sensitive "
            "information exposure.",
            "unsupported_review_conclusion",
        ),
        (
            "uploadPaste",
            "The mutation was NOT_SELECTED because it required authorization.",
            "unsupported_outcome_inference",
        ),
    ],
)
def test_outcome_field_scope(context, name, text, code):
    typed, result, decisions, index = operation_result(context, name, text)
    if code is None:
        assert result == typed and not decisions
    else:
        assert result.operation_interpretations[index].interpretation == WITHHELD_PROSE
        assert result.operation_interpretations[index].manual_follow_up == (
            typed.operation_interpretations[index].manual_follow_up
        )
        assert len(decisions) == 1 and code in decisions[0].rule_codes


def operation_result(context, name, text):
    payload = security_answer_fields(context)
    index = next(i for i, item in enumerate(context.operations) if item.name == name)
    payload["operation_interpretations"][index]["interpretation"] = text
    typed = validate_interpretation(json.dumps(payload), context)
    result, _, decisions = enforce_interpretation_grounding(typed, context)
    return typed, result, decisions, index


@pytest.mark.parametrize(
    "name,text,code",
    [
        (
            "createUser",
            "The successful execution suggests reviewing authorization controls "
            "for account creation.",
            None,
        ),
        (
            "createUser",
            "The successful execution suggests authorization controls should be reviewed.",
            None,
        ),
        (
            "createUser",
            "The Mutation was classified SUCCESS. Potentially insufficient authorization controls "
            "could allow unauthorized account creation. Further testing is required.",
            None,
        ),
        (
            "createUser",
            "If authorization is insufficient, this mutation could permit unauthorized "
            "modification of user accounts.",
            None,
        ),
        ("createUser", "This mutation may allow unauthorized account modification.", None),
        (
            "uploadPaste",
            "The ownerId input raises a possible BOLA concern. "
            "Review which callers may assign ownership.",
            None,
        ),
        (
            "login",
            "The GraphQL error suggests potential authentication or input validation issues.",
            None,
        ),
        (
            "login",
            "The login mutation failed due to authentication issues, "
            "suggesting possible session management problems.",
            "unsupported_outcome_inference",
        ),
        (
            "users",
            "The operation's user-related schema suggests reviewing access controls.",
            None,
        ),
        (
            "users",
            "The users query returns a list of users, which may require pagination or access "
            "control to prevent excessive data exposure.",
            None,
        ),
        ("users", "The query may require pagination to prevent excessive data retrieval.", None),
        ("createUser", "Review controls to prevent privilege escalation.", None),
        (
            "createUser",
            "The schema role may require authorization checks to prevent unauthorized access "
            "or privilege escalation.",
            None,
        ),
        (
            "uploadPaste",
            "The uploadPaste mutation is not selected, but has an 'ownerId' input, which may "
            "require review for ownership control.",
            None,
        ),
        (
            "systemDebug",
            "The systemDebug query has a nested list field 'warnings', which may require review "
            "for potential exposure of debug information.",
            None,
        ),
        (
            "deleteUser",
            "The scanner blocked the mutation for safety. Review the intended access policy.",
            None,
        ),
        (
            "createUser",
            "The application has an authorization bypass allowing arbitrary account creation.",
            "unsupported_review_conclusion",
        ),
        (
            "createUser",
            "The createUser mutation bypasses authorization.",
            "unsupported_review_conclusion",
        ),
        (
            "createUser",
            "The createUser mutation allows unauthorized account modification.",
            "unsupported_review_conclusion",
        ),
        (
            "createUser",
            "Possible access-control weakness warrants review. Unauthorized modification was "
            "successfully demonstrated.",
            "unsupported_review_conclusion",
        ),
        (
            "createUser",
            "This mutation may warrant review, and the scan confirmed "
            "unauthorized account modification.",
            "unsupported_review_conclusion",
        ),
        (
            "createUser",
            "The scan reported a deterministic Finding for this mutation.",
            "unsupported_review_conclusion",
        ),
        ("login", "The login mutation returned HTTP status 200.", None),
        ("login", "The login mutation returned HTTP 401.", "unsupported_execution_claim"),
        ("uploadPaste", "The mutation returned HTTP 401.", "unsupported_execution_claim"),
        (
            "createUser",
            "Potentially insufficient authorization controls could allow unauthorized account "
            "creation. The application has an authorization bypass allowing arbitrary "
            "account creation.",
            "unsupported_review_conclusion",
        ),
        (
            "users",
            "The users query may require pagination or access control to prevent excessive data "
            "exposure, and authorization controls are effective.",
            "unsupported_control_claim",
        ),
        (
            "createUser",
            "The successful execution suggests reviewing authorization controls. "
            "The response ID was 3.",
            "unsupported_review_conclusion",
        ),
        (
            "uploadPaste",
            "The successful execution suggests reviewing authorization controls.",
            "unsupported_execution_claim",
        ),
    ],
)
def test_advisory_calibration_keeps_policy_separate_from_outcome(context, name, text, code):
    original, filtered, decisions, index = operation_result(context, name, text)
    if code is None:
        assert filtered == original and not decisions
    else:
        item = original.operation_interpretations[index]
        assert filtered.operation_interpretations[index] == item.model_copy(
            update={"interpretation": WITHHELD_PROSE}
        )
        assert len(decisions) == 1 and code in decisions[0].rule_codes


@pytest.mark.parametrize(
    "name,text,code",
    [
        (
            "login",
            "Verify whether the login mutation's GraphQL error is due to "
            "missing authentication inputs or another cause.",
            None,
        ),
        (
            "login",
            "Verify whether the login mutation's GraphQL error is due to "
            "authentication or input validation issues.",
            None,
        ),
        (
            "systemDiagnostics",
            "Verify whether the systemDiagnostics query's GraphQL error is due to "
            "query execution or data retrieval issues.",
            None,
        ),
        (
            "login",
            "Verify whether the login mutation's GraphQL error is due to input validation. "
            "This proves authentication is enforced.",
            "unsupported_outcome_inference",
        ),
        (
            "login",
            "The login mutation's GraphQL error is due to missing authentication inputs.",
            "unsupported_outcome_inference",
        ),
        (
            "createUser",
            "The createUser mutation returned a GraphQL error.",
            "unsupported_execution_claim",
        ),
    ],
)
def test_named_causal_questions_are_bounded(context, name, text, code):
    payload = security_answer_fields(context)
    index = next(i for i, item in enumerate(context.operations) if item.name == name)
    payload["operation_interpretations"][index]["manual_follow_up"] = text
    original = validate_interpretation(json.dumps(payload), context)
    filtered, _, decisions = enforce_interpretation_grounding(original, context)
    if code is None:
        assert filtered == original and not decisions
    else:
        item = original.operation_interpretations[index]
        assert filtered.operation_interpretations[index] == item.model_copy(
            update={"manual_follow_up": WITHHELD_PROSE}
        )
        assert len(decisions) == 1 and code in decisions[0].rule_codes


@pytest.mark.parametrize("matching_fact", [True, False])
def test_advisory_theme_still_requires_matching_fact_scope(context, matching_fact):
    second = "login" if matching_fact else "uploadPaste"
    operations = ["endpoint_1/mutation/createUser", f"endpoint_1/mutation/{second}"]
    payload = security_answer_fields(context)
    payload["review_insights"] = [
        {
            "interpretation": "The operation roles warrant review of the intended access policy.",
            "manual_follow_up": "Review which callers the policy permits.",
            "references": reference_items(operations, ["SF1"]),
        }
    ]
    original = validate_interpretation(json.dumps(payload), context)
    filtered, warnings, decisions = enforce_interpretation_grounding(original, context)
    if matching_fact:
        assert filtered == original and not decisions
    else:
        assert filtered.review_insights[0].interpretation == WITHHELD_PROSE
        assert warnings == ("unsupported_review_conclusion",) and len(decisions) == 2


@pytest.mark.parametrize("section", ["summary_interpretation", "review_insights"])
@pytest.mark.parametrize("unsupported", [False, True])
def test_shared_prose_checks_keep_review_and_control_scope(context, section, unsupported):
    payload = security_answer_fields(context)
    references = reference_items(
        [item.operation for item in context.operations if item.name in {"login", "createUser"}],
        ["SF1"],
    )
    text = (
        "The createUser mutation was classified SUCCESS. "
        "Its schema role suggests a review of authorization."
    )
    if unsupported:
        text += " Authentication is enforced for the login and createUser mutations."
    if section == "summary_interpretation":
        payload[section] = {"text": text, "references": references}
    else:
        payload[section] = [
            {
                "interpretation": text,
                "manual_follow_up": "Review the intended access policy.",
                "references": references,
            }
        ]
    typed = validate_interpretation(json.dumps(payload), context)
    result, _, decisions = enforce_interpretation_grounding(typed, context)
    retained = (
        result.summary_interpretation.text
        if section == "summary_interpretation"
        else result.review_insights[0].interpretation
    )
    assert retained == (WITHHELD_PROSE if unsupported else text)
    if unsupported:
        assert len(decisions) == 1 and decisions[0].rule_codes == ("unsupported_control_claim",)
    else:
        assert result == typed and not decisions
