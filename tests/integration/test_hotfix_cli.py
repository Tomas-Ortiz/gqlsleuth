"""End-to-end presentation and safety regressions using only mocked endpoints."""

import json
import re
import socket
import ssl
from io import StringIO

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

import gqlsleuth.cli as cli
from fixtures.cli_output import plain_cli_output
from gqlsleuth.application.active_execution import (
    execute_selected_mutations,
    prepare_active_mutations,
)
from gqlsleuth.application.multiplicity import prepare_multiplicity
from gqlsleuth.application.safe_execution import execute_generated_queries
from gqlsleuth.domain.active import MutationDecision
from gqlsleuth.domain.analysis import InterestPriority, OperationCategory
from gqlsleuth.domain.models import ScanMode
from gqlsleuth.infrastructure.http import HttpClient
from gqlsleuth.presentation.console import CONSOLE_THEME


@pytest.mark.parametrize("mode", [ScanMode.SAFE, ScanMode.ACTIVE])
def test_large_inventory_is_complete_before_selection(phase_ten_scan, monkeypatch, mode):
    queries = " ".join(f"fixtureQuery{i:03}: String" for i in range(280))
    mutations = " ".join(f"fixtureMutation{i:03}: String" for i in range(213))
    safe, _ = phase_ten_scan(
        f"type Query {{ {queries} }} type Mutation {{ {mutations} }}"
        "type Subscription { fixtureEvent: String }",
        mode=mode,
    )
    output = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=output, width=125, theme=CONSOLE_THEME))
    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)

    def inventory():
        text = plain_cli_output(output.getvalue())
        start = text.index("DISCOVERED OPERATIONS")
        end = (
            text.index("ACTIVE VALIDATION")
            if "ACTIVE VALIDATION" in text
            else text.index("SECURITY ASSESSMENT")
        )
        return text[start:end]

    def select(*args, **kwargs):
        text = inventory()
        assert "fixtureMutation212" in text
        assert "mutation {" not in text and "Variables:" not in text
        return ""

    monkeypatch.setattr(cli.typer, "prompt", select)
    result = CliRunner().invoke(cli.app, ["scan", "https://example.com", "--mode", mode.value])
    assert result.exit_code == 0, result.exception
    text = plain_cli_output(output.getvalue())
    assert text.count("GRAPHQL OVERVIEW") == text.count("DISCOVERED OPERATIONS") == 1
    assert text.index("GRAPHQL OVERVIEW") < text.index("DISCOVERED OPERATIONS")
    assert text.index("DISCOVERED OPERATIONS") < text.index("SECURITY ASSESSMENT")
    assert text.count("Target: https://example.com/graphql") == 1
    compact = inventory()
    for fields, total in (("fixtureQuery", 280), ("fixtureMutation", 213)):
        assert all(compact.count(f"{fields}{i:03}") == 1 for i in range(total))
    assert compact.count("fixtureEvent") == 1
    identifiers = re.findall(
        r"(?m)^\s*([QMS][1-9]\d*)\s+(?:Query|Mutation|Subscription)\b", compact
    )
    assert len(identifiers) == len(set(identifiers)) == 494
    assert {"Q280", "M213", "S1"}.issubset(identifiers)
    assert "Safety" in compact and "Select" not in compact


@pytest.mark.parametrize(
    "status,body,label",
    [
        (200, {"data": {"createUser": {"id": "fixture-id"}}}, "SUCCESS"),
        (200, {"errors": [{"message": "fixture permission error"}]}, "GRAPHQL_ERROR"),
        (403, {"detail": "fixture HTTP denial"}, "HTTP_ERROR"),
    ],
)
def test_default_mutation_output_prints_observed_body(
    phase_ten_scan, monkeypatch, status, body, label
):
    safe, _ = phase_ten_scan(
        "type Query { health: Boolean } type Mutation { createUser(id: ID!): User } "
        "type User { id: ID! }"
    )
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(status, json=body)

    def execute(preview, *, selected_indices, confirmed, http_settings):
        with HttpClient(transport=httpx.MockTransport(respond)) as client:
            return execute_selected_mutations(
                preview,
                selected_indices=selected_indices,
                confirmed=confirmed,
                client=client,
            )

    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)
    monkeypatch.setattr(cli, "execute_selected_mutations", execute)
    result = CliRunner().invoke(
        cli.app,
        ["scan", "https://example.com", "--mode", "active"],
        input="M1\ny\n\n\n",
    )
    assert result.exit_code == 0, result.exception
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    assert len(requests) == 1
    assert f"Status: {label} | HTTP: {status}" in output
    assert any(
        marker in output
        for marker in ("fixture-id", "fixture permission error", "fixture HTTP denial")
    )


@pytest.mark.parametrize("mode", [ScanMode.SAFE, ScanMode.ACTIVE])
@pytest.mark.parametrize("blocked", [False, True])
def test_compact_execution_summary_labels_blocked_mutations(
    phase_ten_scan, monkeypatch, mode, blocked
):
    safe, _ = phase_ten_scan(
        "type Query { health: Boolean problem: Boolean "
        "deleteNotes: String removeNotes: String burnNotes: String } "
        "type Mutation { createNote: String " + ("deletePaste: String" if blocked else "") + " }",
        mode=mode,
    )
    requests = []

    def respond(request):
        document = json.loads(request.content)["query"]
        requests.append(document)
        if "problem" in document:
            return httpx.Response(200, json={"errors": [{"message": "Mock error"}]})
        return httpx.Response(200, json={"data": {"fixture": True}})

    with HttpClient(transport=httpx.MockTransport(respond)) as client:
        safe = execute_generated_queries(safe.query_generation, client=client)

    def execute(preview, *, selected_indices, confirmed, http_settings):
        with HttpClient(transport=httpx.MockTransport(respond)) as client:
            return execute_selected_mutations(
                preview, selected_indices=selected_indices, confirmed=confirmed, client=client
            )

    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "execute_selected_mutations", execute)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)
    selection = "\n"
    if mode is ScanMode.ACTIVE:
        index = next(
            index
            for index, item in enumerate(prepare_active_mutations(safe).candidates, 1)
            if item.generated_mutation.operation_name == "createNote"
        )
        selection = f"M{index}\ny\n\n\n\n"
    result = CliRunner().invoke(
        cli.app,
        ["scan", "https://example.com", "--mode", mode.value],
        input=selection,
    )
    assert result.exit_code == 0, result.exception
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    summary = output.split("QUERY EXECUTION", 1)[1].split("Show Query responses", 1)[0]
    query_rows = summary.split("MUTATION EXECUTION", 1)[0]
    assert "SUCCESS 1" in query_rows and "GRAPHQL_ERROR 1" in query_rows
    assert "SKIPPED_SAFETY 3" in query_rows
    assert query_rows.count("BLOCKED_SAFETY 1 (Mutation)") == int(blocked)
    assert "MUTATION SAFETY" not in output
    if mode is ScanMode.ACTIVE:
        assert "MUTATION EXECUTION 1 executed, 1 SUCCESS" in summary
        assert "createNote" in requests[-1]
    assert sum(item.startswith("mutation") for item in requests) == int(mode is ScanMode.ACTIVE)
    assert all("deletePaste" not in document for document in requests)


def test_selected_batch_uses_one_placeholder_warning(phase_ten_scan, monkeypatch):
    safe, _ = phase_ten_scan(
        "type Query { health: Boolean } "
        "type Mutation { createUser(id: ID!): String updateUser(id: ID!): String }"
    )
    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)

    def reject_execution(preview, *, selected_indices, confirmed, http_settings):
        assert selected_indices == (1, 2) and not confirmed
        return execute_selected_mutations(
            preview, selected_indices=selected_indices, confirmed=confirmed
        )

    monkeypatch.setattr(cli, "execute_selected_mutations", reject_execution)
    result = CliRunner().invoke(
        cli.app, ["scan", "https://example.com", "--mode", "active"], input="1,2\n\n\n\n"
    )
    assert result.exit_code == 0, result.exception
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    before, previews = output.split("SELECTED MUTATIONS", 1)
    assert "Variables:" not in before
    assert previews.count("Placeholder values may require manual adjustment.") == 1
    assert previews.count("Variables:") == 2
    assert "Batch confirmation declined." in output


def test_resolver_argument_error_shows_retained_schema_without_retry(phase_ten_scan, monkeypatch):
    safe, _ = phase_ten_scan(
        "type Query { health: Boolean } "
        "type Mutation { createNote(note: String, label: String): String }",
    )
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "errors": [
                    {
                        "message": (
                            "The fixture resolver is missing 1 required positional argument: note."
                        )
                    }
                ]
            },
        )

    def execute(preview, *, selected_indices, confirmed, http_settings):
        with HttpClient(transport=httpx.MockTransport(respond)) as client:
            return execute_selected_mutations(
                preview, selected_indices=selected_indices, confirmed=confirmed, client=client
            )

    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)
    monkeypatch.setattr(cli, "execute_selected_mutations", execute)
    run = CliRunner().invoke(
        cli.app,
        ["scan", "https://example.com/graphql", "--mode", "active"],
        input="1\ny\n\n\n",
    )
    assert run.exit_code == 0, (run.exception, run.stdout)
    output = plain_cli_output(run.stdout, normalize_whitespace=True)
    assert "Status: GRAPHQL_ERROR | HTTP: 200" in output
    assert "[M1]" in output
    declarations = output.split("Retained schema arguments: ", 1)[1].split(
        "The server reported", 1
    )[0]
    assert "note: String" in declarations and "label: String" in declarations
    assert "server reported missing resolver arguments" in output
    assert len(requests) == 1 and requests[0]["variables"] == {}


def test_compact_review_restores_high_interest_with_focus(phase_ten_scan, monkeypatch):
    safe, _ = phase_ten_scan(
        "type Query { systemDiagnostics: InternalDebugInfo people: [Person] } "
        "type InternalDebugInfo { detail: String } type Person { id: ID } "
        "type Mutation { loginAdmin(password: String): String }",
    )
    monkeypatch.setattr(cli, "run_safe_execution_scan", lambda *args, **kwargs: safe)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: False)
    args = ["scan", "https://example.com/graphql", "--mode", "active"]
    compact = CliRunner().invoke(cli.app, args)
    verbose = CliRunner().invoke(cli.app, [*args, "--verbose"])
    assert compact.exit_code == verbose.exit_code == 0
    output = plain_cli_output(compact.stdout, normalize_whitespace=True)
    assert "systemDiagnostics" in output.split("SECURITY ASSESSMENT", 1)[0]
    review = output.split("PRIORITIZED REVIEW", 1)[1].split("EXECUTION RESULTS", 1)[0]
    assert "Result Size Limit Review" in review
    assert "Review authentication and session controls" in review
    assert "Review access to diagnostic operations" in review
    assert (
        review.index("loginAdmin")
        < review.index("systemDiagnostics")
        < review.index("query people")
    )
    assert review.count("systemDiagnostics") == 1 and "confirmed vulnerability" not in review
    for text in ("No eligible Query-Depth candidates.", "Capability scope/coverage limitations"):
        assert text not in output
        assert text in plain_cli_output(verbose.stdout, normalize_whitespace=True)


def test_high_impact_candidates_and_authentication_repetition_are_filtered(phase_ten_scan):
    safe, _ = phase_ten_scan(
        "type Query { login(password: String): String health: Boolean } "
        "type Mutation { flushRedis: Boolean initializeAll: Boolean recalculateAll: Boolean "
        "deleteRecord: Boolean mergeAllStock: Boolean rebuildOrderJournal: Boolean "
        "startCatalogImport: Boolean publishMessage: Boolean "
        "initializeProfile: Boolean recalculateInvoice: Boolean }"
    )
    decisions = {
        item.generated_mutation.operation_name: item.decision
        for item in prepare_active_mutations(safe).candidates
    }
    for name in (
        "flushRedis",
        "initializeAll",
        "recalculateAll",
        "deleteRecord",
        "mergeAllStock",
        "rebuildOrderJournal",
        "startCatalogImport",
        "publishMessage",
    ):
        assert decisions[name] is MutationDecision.BLOCKED_SAFETY
    assert decisions["initializeProfile"] is MutationDecision.EXECUTABLE
    assert decisions["recalculateInvoice"] is MutationDecision.EXECUTABLE
    assert {item.base.operation_name for item in prepare_multiplicity(safe).candidates} == {
        "health"
    }
    only_auth, _ = phase_ten_scan("type Query { signIn(password: String): String }")
    assert not prepare_multiplicity(only_auth).candidates


def test_interest_scoring_distinguishes_scope_from_generic_output(phase_ten_scan):
    safe, _ = phase_ten_scan(
        "type Query { users: [User] getUsersFromCompany: [User] audits: [String] "
        "schedule: Schedule transaction: String } type User { id: ID } "
        "type Schedule { transaction: String card: String }"
    )
    operations = {
        operation.name: operation
        for endpoint in safe.query_generation.operation_analysis.endpoints
        for operation in endpoint.operations
    }
    assert operations["users"].priority is InterestPriority.LOW_INTEREST
    assert operations["getUsersFromCompany"].priority is InterestPriority.MEDIUM_INTEREST
    assert OperationCategory.REPORTING in operations["audits"].categories
    assert OperationCategory.BILLING_AND_PAYMENTS not in operations["schedule"].categories
    assert OperationCategory.BILLING_AND_PAYMENTS in operations["transaction"].categories


@pytest.mark.parametrize(
    "error,expected",
    [
        (socket.gaierror("fixture secret"), "DNS resolution failed"),
        (ConnectionRefusedError("fixture secret"), "Connection refused"),
        (ConnectionResetError("fixture secret"), "Connection reset"),
        (ssl.SSLCertVerificationError("fixture secret"), "TLS certificate verification failed"),
    ],
)
def test_transport_cause_is_concise_and_secret_free(monkeypatch, error, expected):
    def respond(request):
        raise httpx.ConnectError("fixture secret", request=request) from error

    monkeypatch.setattr(
        "httpx._client.HTTPTransport", lambda **kwargs: httpx.MockTransport(respond)
    )
    for verbose in ([], ["--verbose"]):
        result = CliRunner().invoke(cli.app, ["scan", "https://example.com/graphql", *verbose])
        assert result.exit_code == 0, result.exception
        output = plain_cli_output(result.stdout)
        assert expected in output
        assert "fixture secret" not in output
        assert "HTTP 403" not in output
        assert ("No HTTP response" in output) is bool(verbose)


@pytest.mark.parametrize(
    "error_factory,reason",
    [
        (httpx.ConnectTimeout, "HTTP connection timed out"),
        (httpx.ReadTimeout, "HTTP response read timed out"),
        (httpx.RemoteProtocolError, "unexpected connection closure"),
    ],
)
def test_transport_stage_errors(monkeypatch, error_factory, reason):
    def respond(request):
        raise error_factory("fixture private diagnostic", request=request)

    monkeypatch.setattr(
        "httpx._client.HTTPTransport", lambda **kwargs: httpx.MockTransport(respond)
    )
    result = CliRunner().invoke(cli.app, ["scan", "https://example.com/graphql", "--verbose"])
    assert result.exit_code == 0, result.exception
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    assert reason in output and "No HTTP response" in output
    assert "fixture private diagnostic" not in output


def test_tls_hostname_mismatch_is_distinct_from_http_denial(monkeypatch):
    def respond(request):
        error = ssl.SSLCertVerificationError("fixture private hostname")
        error.verify_code = 62
        raise httpx.ConnectError("fixture private diagnostic", request=request) from error

    monkeypatch.setattr(
        "httpx._client.HTTPTransport", lambda **kwargs: httpx.MockTransport(respond)
    )
    result = CliRunner().invoke(cli.app, ["scan", "https://example.com/graphql"])
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    assert result.exit_code == 0, result.exception
    assert "TLS certificate hostname or IP address mismatch." in output
    assert "HTTP 403" not in output and "fixture private" not in output


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 500, 502, 503, 504])
def test_http_errors_remain_http_responses(monkeypatch, status):
    def respond(request):
        return httpx.Response(
            status, headers={"content-type": "text/html"}, text="<html>fixture</html>"
        )

    monkeypatch.setattr(
        "httpx._client.HTTPTransport", lambda **kwargs: httpx.MockTransport(respond)
    )
    result = CliRunner().invoke(cli.app, ["scan", "https://example.com/graphql"])
    assert result.exit_code == 0, result.exception
    output = plain_cli_output(result.stdout, normalize_whitespace=True)
    assert f"HTTP {status}" in output
    assert "TLS certificate" not in output


@pytest.mark.parametrize(
    "body,content_type,reason",
    [
        (b"unclosed{", "application/json", "Invalid JSON response"),
        (b"<html>fixture</html>", "text/html", "HTML response instead of GraphQL JSON"),
    ],
)
def test_invalid_discovery_responses_are_distinct(monkeypatch, body, content_type, reason):
    def respond(request):
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    monkeypatch.setattr(
        "httpx._client.HTTPTransport", lambda **kwargs: httpx.MockTransport(respond)
    )
    result = CliRunner().invoke(cli.app, ["scan", "https://example.com/graphql"])
    assert result.exit_code == 0, result.exception
    assert reason in plain_cli_output(result.stdout, normalize_whitespace=True)
