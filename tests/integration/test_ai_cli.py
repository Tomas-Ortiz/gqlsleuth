"""Offline CLI sequencing and AI fallback without altering completed scan behavior."""

import json
from contextlib import contextmanager
from copy import deepcopy
from io import StringIO

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

import gqlsleuth.cli as cli
from fixtures.ai_response import security_answer_fields
from fixtures.cli_output import plain_cli_output
from gqlsleuth import __version__
from gqlsleuth.ai.models import AIContext
from gqlsleuth.application.active_execution import execute_selected_mutations
from gqlsleuth.application.ai_assistance import interpret_completed_scan
from gqlsleuth.domain.models import ScanMode
from gqlsleuth.infrastructure.http import HttpClient
from gqlsleuth.infrastructure.ollama import OllamaClient
from gqlsleuth.presentation.console import CONSOLE_THEME


@pytest.fixture
def ai_cli(phase_ten_scan, monkeypatch, tmp_path):
    # Durations are now visible; compare presentation with deterministic transport timing.
    monkeypatch.setattr("gqlsleuth.infrastructure.http.perf_counter", lambda: 1.0)
    scans = {mode: phase_ten_scan(mode=mode)[0] for mode in ScanMode}
    events = []
    target_requests = []
    ai_requests = []
    results = []
    behavior = {"fail": None}

    def scan(target, *, mode=ScanMode.SAFE, http_settings=None):
        events.append("safe")
        return scans[mode]

    def target_handler(request):
        target_requests.append(json.loads(request.content))
        return httpx.Response(200, json={"data": None})

    def execute(preview, *, selected_indices=(), confirmed=False, http_settings=None):
        with HttpClient(http_settings, transport=httpx.MockTransport(target_handler)) as client:
            result = execute_selected_mutations(
                preview, selected_indices=selected_indices, confirmed=confirmed, client=client
            )
        results.append(result)
        events.append("active_complete")
        return result

    def ollama_handler(request):
        ai_requests.append(json.loads(request.content))
        if behavior.get("interrupt_at") == len(ai_requests):
            raise KeyboardInterrupt
        if behavior["fail"] == "transport":
            raise httpx.RemoteProtocolError("Private error detail", request=request)
        if behavior["fail"]:
            raise httpx.ConnectError("Private error detail", request=request)
        context = AIContext.model_validate_json(ai_requests[-1]["messages"][1]["content"])
        payload = {
            **security_answer_fields(context),
            "limitations": [],
        }
        invalid = len(ai_requests) <= behavior.get("invalid_count", 0)
        return httpx.Response(
            200,
            json={
                "model": "qwen3:8b",
                "done": True,
                "message": {
                    "role": "assistant",
                    "content": "" if invalid else json.dumps(payload),
                    "thinking": "HIDDEN_REASONING_CANARY",
                },
            },
        )

    def interpret(result, **options):
        events.append("ai")
        before = deepcopy(result)
        output = interpret_completed_scan(
            result, client=OllamaClient(transport=httpx.MockTransport(ollama_handler)), **options
        )
        assert result == before
        return output

    monkeypatch.setattr(cli, "run_safe_execution_scan", scan)
    monkeypatch.setattr(cli, "execute_selected_mutations", execute)
    monkeypatch.setattr(cli, "interpret_completed_scan", interpret)
    monkeypatch.setattr(cli, "_interactive_stdin", lambda: True)
    monkeypatch.chdir(tmp_path)
    return events, target_requests, ai_requests, results, behavior


@pytest.mark.parametrize("mode", ["safe", "active"])
@pytest.mark.parametrize("verbose", [False, True])
@pytest.mark.parametrize("invalid_count", [1, 3])
def test_regeneration_progress_and_reports_follow_all_scanning(
    ai_cli, tmp_path, mode, verbose, invalid_count
):
    events, targets, requests, _, behavior = ai_cli
    behavior["invalid_count"] = invalid_count
    result = invoke(mode, ai=True, reports=True, verbose=verbose, input="1\ny\n")
    assert result.exit_code == 0, result.exception
    text = " ".join(plain_cli_output(result.stdout).split())
    assert "Generating AI-assisted interpretation..." in text
    assert "Regenerating (2/3)..." in text
    assert ("invalid_response" in text) is (verbose or invalid_count == 3)
    assert "REJECTED_CANARY" not in text
    assert len(requests) == min(invalid_count + 1, 3)
    assert len(targets) == int(mode == "active")
    assert events == (["safe", "active_complete", "ai"] if mode == "active" else ["safe", "ai"])
    if invalid_count == 3:
        assert "could not produce a valid interpretation after 3 attempts" in text
        assert ("Deterministic scan completed normally" in text) is verbose
    else:
        assert text.count("AI-ASSISTED INTERPRETATION" if verbose else "AI-ASSISTED SUMMARY") == 1
    report = json.loads(next((tmp_path / "gqlsleuth-reports").glob("*.json")).read_text("utf8"))
    ai_result = report["ai_interpretation"]
    assert ai_result["attempt_count"] == len(requests)
    assert ai_result["validation_failures"] == ["invalid_response"] * invalid_count


@pytest.mark.parametrize("interrupt_at", [1, 2])
def test_ctrl_c_in_ai_generation_aborts_scan_without_regeneration(ai_cli, interrupt_at, tmp_path):
    _, targets, requests, _, behavior = ai_cli
    behavior.update(invalid_count=5, interrupt_at=interrupt_at)
    result = invoke("safe", ai=True, reports=True)
    assert result.exit_code == 130
    assert "Scan cancelled by user." in result.stdout
    assert "Traceback" not in result.stdout
    assert len(requests) == interrupt_at and targets == []
    assert not (tmp_path / "gqlsleuth-reports").exists()


def invoke(mode, *, ai=False, reports=False, input="\n", verbose=False):
    options = ["scan", "https://example.com", "--mode", mode]
    if ai:
        options.append("--ai")
    if verbose:
        options.append("--verbose")
    if reports:
        for format in ("json", "markdown", "html"):
            options.extend(["--format", format])
    return CliRunner().invoke(cli.app, options, input=input + "\n")


@pytest.mark.parametrize("mode", ["safe", "active"])
@pytest.mark.parametrize("ai", [False, True])
@pytest.mark.parametrize("verbose", [False, True])
def test_scan_header_and_terminal_status_lifetimes(ai_cli, monkeypatch, mode, ai, verbose):
    stream = StringIO()
    console = Console(file=stream, force_terminal=True, width=80, theme=CONSOLE_THEME)
    monkeypatch.setattr(cli, "console", console)
    original_status = console.status
    running = []
    activities = []

    @contextmanager
    def tracked_status(message, **kwargs):
        assert not running
        assert kwargs["spinner"] == "line"
        with original_status(message, **kwargs) as status:
            running.append(str(message))
            activities.append(str(message))
            try:
                yield status
            finally:
                running.clear()

    monkeypatch.setattr(console, "status", tracked_status)
    original_scan = cli.run_safe_execution_scan
    original_interpret = cli.interpret_completed_scan

    def scan(*args, **kwargs):
        assert running == ["Scanning target, please wait..."]
        already_displayed = plain_cli_output(stream.getvalue())
        assert f"GQLSleuth {__version__}" in already_displayed
        assert "Author: Tomás Ortiz" in already_displayed
        return original_scan(*args, **kwargs)

    def interpret(*args, **kwargs):
        assert running == ["Generating AI-assisted interpretation..."]
        return original_interpret(*args, **kwargs)

    def require_idle(function):
        def checked(*args, **kwargs):
            assert not running, "Status must stop before presentation or interaction"
            return function(*args, **kwargs)

        return checked

    monkeypatch.setattr(cli, "run_safe_execution_scan", scan)
    monkeypatch.setattr(cli, "interpret_completed_scan", interpret)
    for name in dir(cli):
        if name.startswith("render_"):
            monkeypatch.setattr(cli, name, require_idle(getattr(cli, name)))
    monkeypatch.setattr(cli.typer, "prompt", require_idle(cli.typer.prompt))
    monkeypatch.setattr(cli.typer, "confirm", require_idle(cli.typer.confirm))
    monkeypatch.setattr(cli, "generate_reports", require_idle(cli.generate_reports))
    result = invoke(mode, ai=ai, reports=True, input="1\ny\n", verbose=verbose)
    assert result.exit_code == 0, result.exception
    assert activities == ["Scanning target, please wait..."] + (
        ["Generating AI-assisted interpretation..."] if ai else []
    )
    assert not running
    text = plain_cli_output(stream.getvalue())
    assert text.count("Author: Tomás Ortiz") == 1
    if mode == "active":
        assert text.index("Author: Tomás Ortiz") < text.index("ACTIVE mode:")
        assert len(ai_cli[1]) == 1
    assert len(ai_cli[2]) == int(ai)


@pytest.mark.parametrize("mode", ["safe", "active"])
def test_disabled_ai_makes_no_inference_or_ai_report_section(ai_cli, tmp_path, mode, monkeypatch):
    monkeypatch.setattr(
        cli, "interpret_completed_scan", lambda *args: pytest.fail("AI was enabled without --ai")
    )
    result = invoke(mode, reports=True)
    assert result.exit_code == 0
    assert "AI-Assisted Interpretation" not in result.stdout
    assert ai_cli[2] == []
    report = json.loads(
        next((tmp_path / "gqlsleuth-reports").glob("*.json")).read_text(encoding="utf-8")
    )
    assert "ai_interpretation" not in report


@pytest.mark.parametrize(
    "mode,selection,mutation_count",
    [("safe", "\n", 0), ("active", "\n", 0), ("active", "1\ny\n", 1)],
)
@pytest.mark.parametrize("verbose", [False, True])
def test_one_ai_inference_follows_completed_safe_and_active_behavior(
    ai_cli, mode, selection, mutation_count, verbose
):
    baseline = invoke(mode, input=selection, verbose=verbose)
    events, target_requests, ai_requests, results, _ = ai_cli
    before_requests = list(target_requests)
    events.clear()
    result = invoke(mode, ai=True, input=selection, verbose=verbose)
    assert result.exit_code == baseline.exit_code == 0
    displayed = result.stdout.replace("Generating AI-assisted interpretation...\n", "")
    # Include verbose Operation Review in the deterministic output comparison.
    boundary = "EXECUTION RESULTS" if verbose else "AI-ASSISTED SUMMARY"
    prefix = displayed.split(boundary, 1)[0]
    prefix = "\n".join(line for line in prefix.split("\n") if not line.startswith("AI attempt "))
    baseline_boundary = "EXECUTION RESULTS" if verbose else "IMPORTANT LIMITATIONS"
    expected = baseline.stdout.split(baseline_boundary, 1)[0]
    if not verbose:
        prefix = prefix.rsplit("\n", 2)[0]
        assert expected.startswith(prefix.rstrip())
    else:
        assert prefix == expected
    assert events == (["safe", "active_complete", "ai"] if mode == "active" else ["safe", "ai"])
    assert len(ai_requests) == 1
    assert len(target_requests) == mutation_count * 2
    assert target_requests == before_requests + before_requests
    context = json.loads(ai_requests[0]["messages"][1]["content"])
    assert context["counts"]["mutation_requests"] == mutation_count
    prompt = ai_requests[0]["messages"][0]["content"]
    assert "ordinary totals exclude specialized probes" in prompt
    assert "application renders execution totals" in prompt
    if mode == "active":
        assert results[-1].selected_indices == ((1,) if mutation_count else ())
        assert results[-1].confirmed is bool(mutation_count)
    assert ("AI-ASSISTED INTERPRETATION" if verbose else "AI-ASSISTED SUMMARY") in result.stdout
    assert (
        "AI-generated interpretation" if verbose else "Advisory AI interpretation"
    ) in result.stdout
    assert "HIDDEN_REASONING_CANARY" not in result.stdout


def test_inspecting_a_retained_query_does_not_change_ai_input(ai_cli):
    skipped = invoke("safe", ai=True)
    inspected = invoke("safe", ai=True, input="health\n")
    assert skipped.exit_code == inspected.exit_code == 0
    assert "QUERY RESPONSE" in inspected.stdout and "QUERY RESPONSE" not in skipped.stdout
    _, target_requests, ai_requests, _, _ = ai_cli
    assert target_requests == []
    assert len(ai_requests) == 2 and ai_requests[0] == ai_requests[1]


@pytest.mark.parametrize("fail", [None, "connection", "transport"])
def test_optional_ai_reports_preserve_deterministic_data_even_on_failure(ai_cli, tmp_path, fail):
    ai_cli[-1]["fail"] = fail
    result = invoke("active", ai=True, reports=True)
    assert result.exit_code == 0
    assert len(ai_cli[2]) == 1
    assert ai_cli[1] == []
    paths = tuple((tmp_path / "gqlsleuth-reports").iterdir())
    assert len(paths) == 3
    report = json.loads(
        next(path for path in paths if path.suffix == ".json").read_text(encoding="utf-8")
    )
    assert report["ai_interpretation"]["status"] == ("unavailable" if fail else "success")
    assert report["summary"]["mutation_execution_count"] == 0
    assert report["active"]["confirmed"] is False
    assert not any(item["evidence_type"].startswith("ai") for item in report["evidence"])
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert "HIDDEN_REASONING_CANARY" not in text
        assert "Private error detail" not in text
        if path.suffix != ".json":
            assert "AI-Assisted Interpretation" in text
    if fail:
        assert "AI status: unavailable" in " ".join(result.stdout.split())
        assert "SECURITY ASSESSMENT" in result.stdout
        assert "Traceback" not in result.output
        if fail == "transport":
            assert report["ai_interpretation"]["error_code"] == "transport_failed"
            assert "service became unavailable during inference" in " ".join(result.stdout.split())
            assert "Could not connect" not in result.stdout
