"""The interpretation is display-only, with an explicitly separate fallback."""

import json
from copy import deepcopy
from io import StringIO

import httpx
import pytest
from rich.console import Console

from gqlsleuth.ai.context import build_ai_context
from gqlsleuth.ai.models import AIAnalysisStatus
from gqlsleuth.application.ai_assistance import interpret_completed_scan
from gqlsleuth.infrastructure.ollama import OllamaClient
from gqlsleuth.presentation.console import CONSOLE_THEME, render_ai
from gqlsleuth.reporting.builder import build_report
from gqlsleuth.reporting.models import ReportFormat
from gqlsleuth.reporting.renderers import render_report


def _receive(scan, content, *, reason="stop"):
    calls = []

    def mock(request):
        calls.append(request)
        return httpx.Response(
            200,
            json={
                "model": "qwen3:8b",
                "done": True,
                "done_reason": reason,
                "message": {"role": "assistant", "content": content, "thinking": "THINKING_CANARY"},
            },
        )

    result = interpret_completed_scan(
        scan, client=OllamaClient(transport=httpx.MockTransport(mock))
    )
    return result, calls


def _render(result, *, verbose=False):
    stream = StringIO()
    render_ai(Console(file=stream, width=120, theme=CONSOLE_THEME), result, verbose=verbose)
    return stream.getvalue()


def test_partial_prose_stays_advisory_with_no_semantic_filtering(phase_ten_scan):
    scan, _ = phase_ten_scan("type Query { health: String }")
    before = deepcopy(scan)
    reference = build_ai_context(scan).operations[0].operation
    hypothesis = "The query may be affected by a broken authorization check."
    incorrect_claim = "The health Query executed successfully with HTTP 403"
    manual = "Review whether the condition is reproducible within the authorized scope."
    payload = {
        "summary_interpretation": {"text": hypothesis},
        "operation_interpretations": [
            {"operation": reference, "interpretation": incorrect_claim, "manual_follow_up": manual}
        ],
    }
    result, calls = _receive(scan, json.dumps(payload), reason="length")
    assert result.status is AIAnalysisStatus.SUCCESS
    assert len(calls) == result.attempt_count == 1
    assert not result.validation_failures and not result.quality_warnings
    assert result.interpretation.operation_interpretations[0].interpretation == incorrect_claim
    display = _render(result)
    assert all(text in display for text in (hypothesis, incorrect_claim, manual))
    assert "Verify against deterministic evidence." in display
    assert "THINKING_CANARY" not in display
    assert scan == before and scan.evidence == before.evidence
    assert build_report(scan).summary == build_report(scan, ai_interpretation=result).summary


@pytest.mark.parametrize(
    "content",
    [
        "Review access requirements before drawing a conclusion.",
        '{"summary_interpretation":{"text":"An unfinished response',
    ],
)
def test_unstructured_fallback_is_labeled_and_retains_text(phase_ten_scan, content):
    scan, _ = phase_ten_scan()
    result, calls = _receive(scan, content, reason="length")
    assert result.status is AIAnalysisStatus.UNSTRUCTURED and result.interpretation is None
    assert result.unstructured_text == content and len(calls) == 1
    for verbose in (False, True):
        display = _render(result, verbose=verbose)
        assert "UNSTRUCTURED AI RESPONSE" in display and content in display
        assert "AI status: UNSTRUCTURED" in display and "THINKING_CANARY" not in display
    report = build_report(scan, ai_interpretation=result)
    ai_json = json.loads(render_report(report, ReportFormat.JSON))["ai_interpretation"]
    assert ai_json["status"] == "unstructured" and ai_json["interpretation"] is None
    assert ai_json["unstructured_text"] == content
    for format in (ReportFormat.MARKDOWN, ReportFormat.HTML):
        assert "Unstructured AI response" in render_report(report, format)


def test_unknown_structured_reference_has_no_operation_association(phase_ten_scan):
    scan, _ = phase_ten_scan()
    content = json.dumps(
        {
            "operation_interpretations": [
                {
                    "operation": "endpoint_99/query/notSupplied",
                    "interpretation": "Review this claim.",
                }
            ]
        }
    )
    result, calls = _receive(scan, content)
    assert result.status is AIAnalysisStatus.UNSTRUCTURED
    assert result.interpretation is None and len(calls) == 1
    assert "Review this claim." in _render(result)


def test_known_fact_and_operation_references_are_readable_only_in_prose(phase_ten_scan):
    scan, _ = phase_ten_scan("type Query { items: [Item] } type Item { id: ID }")
    context = build_ai_context(scan)
    operation = context.operations[0].operation
    fact = next(f for f in context.security_facts if f.name == "items")
    text = f"Compare {operation} with {fact.security_fact_ref}."
    content = {"summary_interpretation": {"text": text}}
    result, _ = _receive(scan, json.dumps(content))

    assert result.interpretation.summary_interpretation.text == text
    visible = _render(result)
    assert "Compare items with the list bounding review for items." in visible
    assert operation not in visible and fact.security_fact_ref not in visible


def test_fact_reference_does_not_repeat_the_root_argument(phase_ten_scan):
    scan, _ = phase_ten_scan(
        "type Query { health: String } type Mutation { updateUser(input: UserInput!): ID } "
        "input UserInput { ownerId: ID }"
    )
    fact = next(f for f in build_ai_context(scan).security_facts if f.path == ("input", "ownerId"))
    text = f"See {fact.security_fact_ref}."
    result, _ = _receive(scan, json.dumps({"summary_interpretation": {"text": text}}))

    assert "updateUser (input.ownerId)" in _render(result)


@pytest.mark.parametrize(
    "section, field",
    [("limitations", "text"), ("review_insights", "manual_follow_up")],
)
def test_other_structured_sections_render_when_only_those_are_supplied(
    phase_ten_scan, section, field
):
    scan, _ = phase_ten_scan()
    prose = "The fixture covers only some expected cases."
    result, calls = _receive(scan, json.dumps({section: [{field: prose}]}))

    assert result.status is AIAnalysisStatus.SUCCESS and len(calls) == 1
    assert prose in _render(result)
    assert "AI status: SUCCESS" in _render(result)


def test_empty_output_retries_at_most_three_times(phase_ten_scan):
    scan, _ = phase_ten_scan()
    result, calls = _receive(scan, " ")
    assert result.status is AIAnalysisStatus.INVALID_RESPONSE
    assert len(calls) == result.attempt_count == 3
    assert result.unstructured_text is None
