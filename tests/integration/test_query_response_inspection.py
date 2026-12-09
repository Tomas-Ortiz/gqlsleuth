"""Inspect completed Query results using only local fixtures."""

import base64
import json
from dataclasses import replace
from io import StringIO

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

import gqlsleuth.cli as cli
from fixtures.cli_output import plain_cli_output
from gqlsleuth.application.safe_execution import execute_generated_queries
from gqlsleuth.domain.models import ScanMode
from gqlsleuth.infrastructure.http import HttpClient
from gqlsleuth.presentation.console import CONSOLE_THEME
from gqlsleuth.presentation.responses import MAX_COMPACT_MUTATION_RESPONSE_BYTES


@pytest.mark.parametrize("mode", [ScanMode.SAFE, ScanMode.ACTIVE])
def test_inspects_multiple_retained_queries_without_requests(
    phase_ten_scan, monkeypatch, tmp_path, mode
):
    original, _ = phase_ten_scan(
        "type Query { health: String errorCase: String rejectCase: String "
        "timeoutCase: String readAndBurn: String largeCase: String }",
        mode=mode,
    )
    tail = "FIXTURE_UNDISPLAYED_TAIL"
    oversized = ("x" * MAX_COMPACT_MUTATION_RESPONSE_BYTES + tail).encode()
    responses = {
        "health": httpx.Response(200, json={"data": {"health": "fixture success"}}),
        "errorCase": httpx.Response(200, json={"errors": [{"message": "fixture GraphQL error"}]}),
        "rejectCase": httpx.Response(403, text="fixture HTTP denial"),
        "largeCase": httpx.Response(200, content=oversized),
    }

    def respond(request):
        document = json.loads(request.content)["query"]
        if "timeoutCase" in document:
            raise httpx.ReadTimeout("fixture private transport detail", request=request)
        return next(response for name, response in responses.items() if name in document)

    with HttpClient(transport=httpx.MockTransport(respond)) as client:
        saved = execute_generated_queries(original.query_generation, client=client)
    before = [
        (result.operation_name, result.status, result.response) for result in saved.executions
    ]
    monkeypatch.setattr(HttpClient, "send", lambda *args: pytest.fail("Inspection sent HTTP"))
    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: saved)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)
    health = next(
        index for index, item in enumerate(saved.executions, 1) if item.operation_name == "health"
    )
    stage_input = "\n" if mode is ScanMode.ACTIVE else ""
    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            "https://example.com/graphql",
            "--mode",
            mode.value,
            "-f",
            "json",
            "-o",
            str(tmp_path),
        ],
        input=stage_input
        + (
            f"?\nunknownName\nQ{health},health\n"
            f"Q{health},errorCase,rejectCase,timeoutCase,readAndBurn,largeCase\n"
            f"errorCase,Q{health},rejectCase,timeoutCase,readAndBurn\n"
        ),
    )
    assert result.exit_code == 0, (result.exception, result.stdout)
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    assert output.index("EXECUTION RESULTS") < output.index("Show Query responses")
    assert output.count("DISCOVERED OPERATIONS") == 1
    assert output.count("Unknown Query ID or name.") == 2
    assert "Select up to 5 Query responses." in output
    assert "Select each Query only once." in output
    assert output.count("QUERY RESPONSE") == 5
    responses_output = output.split("QUERY RESPONSE", 1)[1]
    assert responses_output.index("errorCase") < responses_output.index(f"[Q{health}] health")
    assert "Endpoint:" not in responses_output
    assert "Status: SUCCESS | HTTP: 200" in output and "fixture success" in output
    assert "Status: GRAPHQL_ERROR | HTTP: 200" in output and "fixture GraphQL error" in output
    assert "Status: HTTP_ERROR | HTTP: 403" in output and "fixture HTTP denial" in output
    assert "Status: NETWORK_FAILURE | HTTP: None" in output
    assert (
        "HTTP response read timed out" in output
        and "fixture private transport detail" not in output
    )
    assert "Status: SKIPPED_SAFETY" in output and "The Query was not sent." in output
    large = CliRunner().invoke(
        cli.app,
        ["scan", "https://example.com/graphql", "--mode", mode.value],
        input=stage_input + "largeCase\n",
    )
    assert large.exit_code == 0, large.exception
    assert "Response truncated" in large.stdout and tail not in large.stdout
    report = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert report["report_schema_version"] == 2
    assert oversized in [
        base64.b64decode(item["response_body"]["data"])
        for item in report["evidence"]
        if item.get("response_body")
    ]
    assert before == [
        (result.operation_name, result.status, result.response) for result in saved.executions
    ]


def test_same_name_on_two_endpoints_requires_unique_index(phase_ten_scan, monkeypatch):
    safe, _ = phase_ten_scan("type Query { health: String }")
    (first,) = safe.executions
    second = replace(
        first,
        generated_query=replace(
            first.generated_query,
            operation=replace(
                first.generated_query.operation, endpoint="https://second.example/graphql"
            ),
        ),
    )
    console = Console(file=StringIO(), width=100, theme=CONSOLE_THEME)
    monkeypatch.setattr(cli, "console", console)
    entries = iter(("health", "Q2,Q2", "Q2"))
    monkeypatch.setattr(console, "input", lambda *args: next(entries))
    ids = {
        (item.endpoint, "query", "health"): f"Q{index}"
        for index, item in enumerate((first, second), 1)
    }
    cli._inspect_query_responses((first, second), operation_ids=ids)
    output = console.file.getvalue()
    assert "health is ambiguous. Use Query ID Q1, Q2." in output
    assert "Select each Query only once." in output
    assert output.count("QUERY RESPONSE\n") == 1
    assert "Endpoint: https://second.example/graphql" in output


@pytest.mark.parametrize("interactive", [False, True])
def test_compact_scan_can_skip_inspection(phase_ten_scan, monkeypatch, interactive):
    safe, _ = phase_ten_scan("type Query { health: String }", mode=ScanMode.SAFE)
    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: interactive)
    result = CliRunner().invoke(cli.app, ["scan", "https://example.com/graphql"], input="\n")
    assert result.exit_code == 0, result.exception
    assert ("Show Query responses" in result.stdout) is interactive
    assert "QUERY RESPONSE\n" not in result.stdout


def test_large_schema_keeps_skipped_queries_inspectable_by_name(phase_ten_scan, monkeypatch):
    queries = " ".join(f"fixtureQuery{i:03}: String" for i in range(280))
    mutations = " ".join(f"fixtureMutation{i:03}: String" for i in range(213))
    safe, _ = phase_ten_scan(
        f"type Query {{ {queries} }} type Mutation {{ {mutations} }}", mode=ScanMode.SAFE
    )
    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)
    result = CliRunner().invoke(
        cli.app, ["scan", "https://example.com/graphql"], input="fixtureQuery279\n"
    )
    assert result.exit_code == 0, result.exception
    output = plain_cli_output(result.stdout)
    start = output.index("Show Query responses")
    inspected = output[start:]
    assert inspected.count("] fixtureQuery279") == 1
    assert "SKIPPED_LIMIT" in inspected and "safe execution limit of 20 was reached" in inspected
    assert "fixtureMutation212" not in inspected
    assert inspected.count("QUERY RESPONSE\n") == 1
