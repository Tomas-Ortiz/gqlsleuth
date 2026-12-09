"""Keep operation context small and rank only allowlisted recorded evidence."""

import json
from io import StringIO

import httpx
import pytest
from rich.console import Console

from gqlsleuth.ai.context import build_ai_context, serialize_context
from gqlsleuth.ai.models import MAX_AI_OPERATIONS, MAX_CONTEXT_BYTES
from gqlsleuth.ai.prompt import build_system_prompt
from gqlsleuth.application.active_execution import (
    execute_selected_mutations,
    prepare_active_mutations,
)
from gqlsleuth.application.ai_assistance import interpret_completed_scan
from gqlsleuth.application.safe_execution import execute_generated_queries
from gqlsleuth.domain.analysis import InterestPriority
from gqlsleuth.domain.execution import QueryExecutionStatus
from gqlsleuth.domain.models import ScanMode
from gqlsleuth.infrastructure.http import HttpClient
from gqlsleuth.infrastructure.ollama import OllamaClient
from gqlsleuth.presentation.console import CONSOLE_THEME, render_ai


@pytest.mark.parametrize("mode", [ScanMode.SAFE, ScanMode.ACTIVE])
def test_top_review_candidates_include_discovered_mutations_and_high_query(phase_ten_scan, mode):
    scan, requests = phase_ten_scan(
        "type Query { systemDiagnostics: InternalDebugInfo users: [String] health: Boolean } "
        "type InternalDebugInfo { detail: String } type Session { accessToken: String } "
        "type Mutation { login(username: String, password: String): Session "
        "createUser(role: String): Boolean }",
        mode=mode,
    )
    completed = scan
    if mode is ScanMode.ACTIVE:
        preview = prepare_active_mutations(scan)
        index = next(
            index
            for index, item in enumerate(preview.candidates, 1)
            if item.generated_mutation.operation_name == "login"
        )
        with HttpClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, json={"errors": [{"message": "Fixture error"}]})
            )
        ) as client:
            completed = execute_selected_mutations(
                preview, selected_indices=(index,), confirmed=True, client=client
            )
    context = build_ai_context(completed)
    assert context == build_ai_context(completed)
    assert context.operations[0].name == "login"
    assert {item.name for item in context.operations[1:3]} == {"createUser", "systemDiagnostics"}
    assert [item.priority for item in context.operations[:3]] == [
        InterestPriority.CRITICAL_INTEREST,
        InterestPriority.HIGH_INTEREST,
        InterestPriority.HIGH_INTEREST,
    ]
    assert context.counts["mutation_requests"] == int(mode is ScanMode.ACTIVE)
    assert not any(item["query"].startswith("mutation") for item in requests)
    login = context.operations[0]
    assert (login.attempted, login.execution_status) == (
        (True, QueryExecutionStatus.GRAPHQL_ERROR) if mode is ScanMode.ACTIVE else (False, None)
    )
    assert set(login.schema_structure.input_paths) == {("password",), ("username",)}
    prompt = " ".join(build_system_prompt(context).split())
    assert "CRITICAL, then HIGH" in prompt and "SAFE never executes Mutations" in prompt
    assert "Leave execution counts to the application" in prompt

    calls = []
    reply = {
        "summary_interpretation": {"text": "All Mutations executed successfully."},
        "operation_interpretations": [
            {"operation": item.operation, "interpretation": f"Advisory for {item.name}."}
            for item in reversed(context.operations)
        ],
    }

    def model(request):
        calls.append(request)
        return httpx.Response(
            200,
            json={
                "model": "qwen3:8b",
                "done": True,
                "message": {"role": "assistant", "content": json.dumps(reply)},
            },
        )

    result = interpret_completed_scan(
        completed, client=OllamaClient(transport=httpx.MockTransport(model))
    )
    for verbose in (False, True):
        stream = StringIO()
        render_ai(Console(file=stream, width=120, theme=CONSOLE_THEME), result, verbose=verbose)
        output = stream.getvalue()
        assert "All Mutations executed successfully." in output
        for item in context.operations[:3]:
            assert f"Advisory for {item.name}." in output
        for item in context.operations[3:]:
            assert (f"Advisory for {item.name}." in output) is verbose
        if not verbose:
            offsets = [
                output.index(f"Advisory for {item.name}.") for item in context.operations[:3]
            ]
            assert offsets == sorted(offsets)
    assert len(calls) == result.attempt_count == 1
    assert not result.validation_failures and result.withheld_fields is None


def test_large_schema_reserves_room_for_lower_interest_observed_error(phase_ten_scan):
    queries = " ".join(f"health{i:03}: String" for i in range(279))
    mutations = " ".join(f"resetPasswordAdmin{i:03}: String" for i in range(213))
    scan, _ = phase_ten_scan(
        f"type Query {{ systemDebug: String {queries} }} type Mutation {{ {mutations} }}",
        mode=ScanMode.SAFE,
    )

    def respond(request):
        query = json.loads(request.content)["query"]
        if "systemDebug" in query:
            return httpx.Response(
                200,
                json={"errors": [{"message": "missing 2 required positional arguments: CANARY"}]},
            )
        return httpx.Response(200, json={"data": {"secret": "RESPONSE_VALUE_CANARY"}})

    with HttpClient(transport=httpx.MockTransport(respond)) as client:
        scan = execute_generated_queries(scan.query_generation, client=client)
    context = build_ai_context(scan)
    serialized = serialize_context(context)
    assert serialized == serialize_context(build_ai_context(scan))
    assert context.metadata.operations_total == 493
    assert context.metadata.operations_included == len(context.operations) <= MAX_AI_OPERATIONS
    assert context.metadata.operations_omitted == 493 - len(context.operations)
    assert len(serialized.encode()) == context.metadata.serialized_bytes <= MAX_CONTEXT_BYTES
    assert len({item.operation for item in context.operations}) == len(context.operations)
    assert all(
        item.priority in {InterestPriority.CRITICAL_INTEREST, InterestPriority.HIGH_INTEREST}
        for item in context.operations[:-1]
    )
    observed = context.operations[-1]
    assert observed.name == "systemDebug" and observed.priority is InterestPriority.MEDIUM_INTEREST
    assert observed.execution_status is QueryExecutionStatus.GRAPHQL_ERROR
    assert observed.response_observation == "resolver_missing_arguments"
    assert "CANARY" not in serialized and "example.com" not in serialized


def test_within_priority_observed_error_precedes_plain_success(phase_ten_scan):
    scan, _ = phase_ten_scan("type Query { debugAdminA: String debugAdminB: String }")
    tied = build_ai_context(scan)
    assert tuple(item.name for item in tied.operations) == ("debugAdminA", "debugAdminB")

    def respond(request):
        query = json.loads(request.content)["query"]
        if "debugAdminB" in query:
            return httpx.Response(200, json={"errors": [{"message": "Fixture error"}]})
        return httpx.Response(200, json={"data": {"debugAdminA": "EXACT_VALUE_CANARY"}})

    with HttpClient(transport=httpx.MockTransport(respond)) as client:
        context = build_ai_context(execute_generated_queries(scan.query_generation, client=client))
    error, success = context.operations
    assert error.priority is success.priority
    assert (error.name, success.name) == ("debugAdminB", "debugAdminA")
    assert success.response_observation == "non_null_data"
    assert "EXACT_VALUE_CANARY" not in serialize_context(context)
