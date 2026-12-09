"""Bounded content regeneration cannot become transport or target-request retrying."""

import json
from copy import deepcopy
from dataclasses import asdict

import httpx
import pytest

from fixtures.ai_response import reference_items, security_answer_fields
from gqlsleuth.ai.context import build_ai_context, serialize_context
from gqlsleuth.ai.models import MAX_AI_ATTEMPTS, AIAnalysisStatus, AIServiceError
from gqlsleuth.ai.prompt import build_response_schema, build_system_prompt
from gqlsleuth.ai.regeneration import corrective_instruction
from gqlsleuth.application.ai_assistance import interpret_completed_scan
from gqlsleuth.infrastructure.http import HttpClient
from gqlsleuth.infrastructure.ollama import OllamaClient
from gqlsleuth.reporting.builder import build_report
from gqlsleuth.reporting.models import ReportFormat
from gqlsleuth.reporting.renderers import render_report


@pytest.fixture
def scan(phase_ten_scan):
    return phase_ten_scan()[0]


def answer(context):
    return security_answer_fields(context)


def test_initial_prompt_and_schema_keep_inference_and_limitations_calibrated(scan):
    context = build_ai_context(scan)
    prompt = " ".join(build_system_prompt(context).split())
    assert "A scan skip says nothing about target policy" in prompt
    assert (
        "motivate investigation of plausible causes, but does not establish a cause or control"
        in prompt
    )
    assert "Match each security fact to its own operation and endpoint" in prompt
    assert "Context omissions describe AI input, not schema retrieval" in prompt
    schema = build_response_schema(context)
    limitation = schema["$defs"]["AIInterpretiveLimitation"]["properties"]["text"]
    assert limitation["maxLength"] == 500
    assert "finish naturally" in limitation["description"]
    assert schema["$defs"]["AISummaryInterpretation"]["properties"]["text"]["maxLength"] == 800


def envelope(content):
    return {"model": "qwen3:8b", "done": True, "message": {"role": "assistant", "content": content}}


def test_useful_partial_reply_is_accepted_without_regeneration(scan):
    context = build_ai_context(scan)
    good = answer(context)
    operation = good["operation_interpretations"][0]
    operation["interpretation"] = "This operation may warrant manual authorization review."
    del operation["manual_follow_up"]
    good["operation_interpretations"] = [operation]
    del good["review_insights"], good["limitations"]
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json=envelope(json.dumps(good)))

    result = interpret_completed_scan(
        scan, client=OllamaClient(transport=httpx.MockTransport(handler))
    )
    assert result.status is AIAnalysisStatus.SUCCESS
    assert result.attempt_count == len(seen) == 1 and not result.validation_failures
    assert len(result.interpretation.operation_interpretations) == 1
    assert (
        result.interpretation.operation_interpretations[0].interpretation
        == operation["interpretation"]
    )
    assert result.interpretation.operation_interpretations[0].manual_follow_up == ""
    assert build_report(scan).summary == build_report(scan, ai_interpretation=result).summary


@pytest.mark.parametrize("invalid_count", [0, 1, 2, 3, 5])
def test_bounded_regeneration_same_context_final_only_and_reports(scan, invalid_count, monkeypatch):
    assert MAX_AI_ATTEMPTS == 3
    context = build_ai_context(scan)
    before = deepcopy(scan)
    requests = []
    progress = []
    good = answer(context)

    def handler(request):
        assert request.url.host == "127.0.0.1"
        assert request.extensions["timeout"]["read"] == 77
        requests.append(json.loads(request.content))
        content = "" if len(requests) <= invalid_count else json.dumps(good)
        reply = envelope(content)
        reply["message"]["thinking"] = "REJECTED_PROSE_CANARY"
        return httpx.Response(200, json=reply)

    monkeypatch.setattr(HttpClient, "send", lambda *a, **k: pytest.fail("Extra target request"))
    result = interpret_completed_scan(
        scan,
        client=OllamaClient(transport=httpx.MockTransport(handler), timeout_seconds=77),
        on_progress=progress.append,
    )
    attempts = min(invalid_count + 1, MAX_AI_ATTEMPTS)
    assert len(requests) == result.attempt_count == attempts
    assert result.validation_failures == ("invalid_response",) * min(invalid_count, MAX_AI_ATTEMPTS)
    assert scan == before and scan.evidence == before.evidence
    assert all(p["messages"][1]["content"] == serialize_context(context) for p in requests)
    assert all(p["format"] == requests[0]["format"] for p in requests)
    assert len({p["messages"][0]["content"] for p in requests}) == attempts
    for payload in requests:
        assert len(payload["messages"]) == 2
        assert "REJECTED_PROSE_CANARY" not in json.dumps(payload)
        assert payload["think"] is False and payload["stream"] is False
    assert "REJECTED_PROSE_CANARY" not in str(asdict(result))
    assert [(e.attempt, e.state) for e in progress] == [
        pair
        for n in range(1, attempts + 1)
        for pair in [(n, "started"), (n, "rejected" if n <= invalid_count else "accepted")]
    ]
    if invalid_count >= MAX_AI_ATTEMPTS:
        assert result.status is AIAnalysisStatus.INVALID_RESPONSE
        assert result.interpretation is None
        assert "after 3 attempts" in result.error_message
    else:
        assert result.status is AIAnalysisStatus.SUCCESS
        assert (
            result.interpretation.summary_interpretation.text
            == good["summary_interpretation"]["text"]
        )
    report = build_report(scan, ai_interpretation=result)
    for format in ReportFormat:
        text = render_report(report, format)
        assert "REJECTED_PROSE_CANARY" not in text
    canonical = json.loads(render_report(report, ReportFormat.JSON))["ai_interpretation"]
    assert canonical["attempt_count"] == attempts
    assert canonical["validation_failures"] == list(result.validation_failures)
    assert len(requests) == attempts  # Rendering never calls inference.


@pytest.mark.parametrize(
    "code,phrase",
    [
        ("duplicate_operation_reference", "at most once"),
        ("invalid_json", "complete JSON"),
        ("invalid_schema", "field types"),
        ("invalid_response", "complete JSON"),
        ("unknown_operation_reference", "exact supplied references"),
        ("invalid_security_references", "exact supplied references"),
        ("missing_summary_references", "exact supplied references"),
        ("insufficient_insight_references", "two or three distinct"),
        ("output_token_limit_reached", "output generation limit"),
    ],
)
def test_each_known_content_failure_has_safe_distinct_correction(scan, code, phrase):
    seen = []
    context = build_ai_context(scan)

    class Client:
        def interpret(self, supplied, **options):
            seen.append((supplied, options))
            if len(seen) == 1:
                raise AIServiceError(AIAnalysisStatus.INVALID_RESPONSE, code, "PRIVATE_CANARY")
            return OllamaClient(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(200, json=envelope(json.dumps(answer(context))))
                )
            ).interpret(supplied, **options)

    result = interpret_completed_scan(scan, client=Client())
    assert result.status is AIAnalysisStatus.SUCCESS and result.attempt_count == 2
    assert seen[0][0] is seen[1][0]
    assert {k: v for k, v in seen[1][1].items() if k != "on_usage"} == {
        "validation_codes": (code,),
        "attempt": 2,
    }
    correction = corrective_instruction(code, 2)
    assert phrase in correction and "COMPLETE" in correction
    assert "PRIVATE_CANARY" not in correction
    assert "PRIVATE_CANARY" not in str(result)
    assert corrective_instruction("PRIVATE_CANARY", 2) is None


@pytest.mark.parametrize("failure", ["connect", "timeout", "transport", "missing", "http"])
def test_provider_errors_stop_without_regeneration(scan, failure):
    calls = []

    def handler(request):
        calls.append(request)
        if failure == "missing":
            return httpx.Response(404, json={"error": "model qwen3:8b not found"})
        if failure == "http":
            return httpx.Response(500, text="PRIVATE_CANARY")
        error = {
            "connect": httpx.ConnectError,
            "timeout": httpx.ReadTimeout,
            "transport": httpx.RemoteProtocolError,
        }[failure]
        raise error("PRIVATE_CANARY", request=request)

    result = interpret_completed_scan(
        scan, client=OllamaClient(transport=httpx.MockTransport(handler))
    )
    assert len(calls) == result.attempt_count == 1
    assert result.validation_failures == ()
    assert result.interpretation is None and "PRIVATE_CANARY" not in str(result)


@pytest.mark.parametrize("interrupt_at", [1, 2])
def test_interrupt_never_starts_another_attempt(scan, interrupt_at):
    calls = []

    def handler(request):
        calls.append(request)
        if len(calls) == interrupt_at:
            raise KeyboardInterrupt
        return httpx.Response(200, json=envelope(""))

    with pytest.raises(KeyboardInterrupt):
        interpret_completed_scan(scan, client=OllamaClient(transport=httpx.MockTransport(handler)))
    assert len(calls) == interrupt_at


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_invalid_configuration_never_attempts(scan, timeout):
    result = interpret_completed_scan(scan, timeout_seconds=timeout)
    assert result.attempt_count == 0 and result.error_code == "invalid_configuration"
    assert result.validation_failures == ()


@pytest.mark.parametrize("failure", ["json", "schema", "reference", "duplicate"])
def test_readable_structural_failures_return_unstructured_without_retry(scan, failure):
    context = build_ai_context(scan)
    good = answer(context)
    invalid = deepcopy(good)
    if failure == "schema":
        invalid["extra"] = "PRIVATE_CANARY"
    elif failure == "reference":
        invalid["summary_interpretation"]["references"] = reference_items(
            ["endpoint_1/query/invented"]
        )
    elif failure == "duplicate":
        invalid["operation_interpretations"][1] = invalid["operation_interpretations"][0]
    calls = []

    def handler(request):
        calls.append(json.loads(request.content))
        content = json.dumps(good if len(calls) > 1 else invalid)
        if failure == "json" and len(calls) == 1:
            content = "not JSON PRIVATE_CANARY"
        return httpx.Response(200, json=envelope(content))

    result = interpret_completed_scan(
        scan, client=OllamaClient(transport=httpx.MockTransport(handler))
    )
    assert result.status is AIAnalysisStatus.UNSTRUCTURED and result.attempt_count == 1
    assert result.validation_failures == ()
    assert result.interpretation is None
    assert result.unstructured_text == (
        "not JSON PRIVATE_CANARY" if failure == "json" else json.dumps(invalid)
    )
    assert len(calls) == 1 and "PRIVATE_CANARY" not in json.dumps(calls[0])


def test_transport_failure_during_regeneration_stops_immediately(scan):
    calls = []

    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(200, json=envelope(""))
        raise httpx.ReadError("PRIVATE_CANARY", request=request)

    result = interpret_completed_scan(
        scan, client=OllamaClient(transport=httpx.MockTransport(handler))
    )
    assert result.status is AIAnalysisStatus.UNAVAILABLE and result.attempt_count == 2
    assert result.error_code == "transport_failed"
    assert result.validation_failures == ("invalid_response",)
    assert result.interpretation is None and len(calls) == 2


def test_unknown_validation_code_is_not_retried(scan):
    class Client:
        calls = 0

        def interpret(self, context, **options):
            self.calls += 1
            raise AIServiceError(
                AIAnalysisStatus.INVALID_RESPONSE, "future_category", "Controlled error"
            )

    client = Client()
    result = interpret_completed_scan(scan, client=client)
    assert result.attempt_count == client.calls == 1
    assert result.validation_failures == ()


def test_distinct_corrections_accumulate_without_repeated_paragraphs(scan):
    context = build_ai_context(scan)
    good = answer(context)
    codes = ("invalid_response", "output_token_limit_reached")
    calls = []

    def handler(request):
        calls.append(json.loads(request.content))
        reply = envelope("" if len(calls) <= len(codes) else json.dumps(good))
        reply["message"]["thinking"] = "REJECTED_CANARY"
        if len(calls) == 2:
            reply["done_reason"] = "length"
        return httpx.Response(200, json=reply)

    result = interpret_completed_scan(
        scan, client=OllamaClient(transport=httpx.MockTransport(handler))
    )
    assert result.status is AIAnalysisStatus.SUCCESS
    assert result.attempt_count == len(calls) == 3
    assert result.validation_failures == codes
    for attempt, request in enumerate(calls[1:], 2):
        distinct = tuple(dict.fromkeys(codes[: attempt - 1]))
        prompt = request["messages"][0]["content"]
        assert prompt.endswith(corrective_instruction(distinct, attempt))
        assert "REJECTED_CANARY" not in json.dumps(request)
        assert request["messages"][1] == calls[0]["messages"][1]
        assert request["format"] == calls[0]["format"]
        assert prompt.count("Use exactly the supplied structured schema") == 1
    assert corrective_instruction(("incomplete_prose", "PRIVATE_CANARY"), 2) is None
