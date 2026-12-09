"""Compact and detailed Rich views of existing results; never initiate scanner work."""

from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http import HTTPStatus
from json import dumps
from pathlib import Path
from urllib.parse import urlsplit

from rich import box
from rich.console import Console, Group
from rich.padding import Padding
from rich.panel import Panel
from rich.status import Status
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from gqlsleuth.ai.models import AI_NOTICE, AIAnalysisStatus, AIInterpretationResult
from gqlsleuth.application.active_execution import (
    ActiveExecutionScanResult,
    ActiveMutationPreviewResult,
)
from gqlsleuth.application.differential_review import DifferentialScanResult
from gqlsleuth.application.operation_analysis import EndpointOperationAnalysisResult
from gqlsleuth.application.progressive_introspection import ProgressiveRecoveryResult
from gqlsleuth.application.safe_execution import QueryExecutionResult, SafeExecutionScanResult
from gqlsleuth.application.schema_parsing import EndpointSchemaResult
from gqlsleuth.domain.active import MutationDecision, MutationPreview
from gqlsleuth.domain.analysis import PRIORITY_RANK, InterestPriority, OperationKind
from gqlsleuth.domain.differential import DIFFERENTIAL_NOTICE
from gqlsleuth.domain.execution import QueryExecutionStatus
from gqlsleuth.domain.models import ConfidenceLevel, ScanMode
from gqlsleuth.domain.query_generation import QueryGenerationResult
from gqlsleuth.domain.security_review import (
    SECURITY_REVIEW_NOTICE,
    GraphQLSecurityReviewResult,
)
from gqlsleuth.graphql.active_execution import destructive_tokens
from gqlsleuth.graphql.response_json import decode_response_json
from gqlsleuth.infrastructure.http import HttpResponse
from gqlsleuth.infrastructure.redirect_consent import RedirectNotice
from gqlsleuth.presentation.capabilities import capability_wording
from gqlsleuth.presentation.differential import present_differential
from gqlsleuth.presentation.discovery_scope import discovery_scope_notes
from gqlsleuth.presentation.endpoints import endpoint_groups
from gqlsleuth.presentation.limits import MAX_HUMAN_INVENTORY_ITEMS, showing_notice
from gqlsleuth.presentation.object_lookup import (
    FOLLOW_UP_NOTICE,
    ObjectLookupFollowUpHint,
    follow_up_commands,
    object_lookup_follow_ups,
)
from gqlsleuth.presentation.priorities import priority_label, style_priority_terms
from gqlsleuth.presentation.responses import (
    MAX_COMPACT_MUTATION_RESPONSE_BYTES,
    MAX_HUMAN_RESPONSE_BODY_BYTES,
    NULL_DATA_NOTICE,
    SUCCESS_NOTICE,
    present_response,
    present_response_body,
    success_with_null_data,
)
from gqlsleuth.presentation.security_review import (
    candidate_facts,
    candidate_label,
    candidate_summary,
    review_wording,
)
from gqlsleuth.presentation.statuses import status_text
from gqlsleuth.presentation.terminology import category_label, execution_reason, rule_explanation

CONSOLE_THEME = Theme(
    {
        "gql.heading": "bold",
        "gql.section": "bold bright_white",
        "gql.response": "dim bold",
        "gql.positive": "green",
        "gql.warning": "yellow",
        "gql.error": "bold red",
        "gql.metadata": "cyan",
        "gql.operation": "bold cyan",
        "gql.secondary": "dim",
    }
)


def render_root_help(console: Console, commands: tuple[tuple[str, str], ...]) -> None:
    """Group common scan options within Commands, followed by standalone examples."""
    blocks: list[Table | Padding] = []
    command_width = max((len(name) for name, _ in commands), default=0)
    for name, description in commands:
        row = Table.grid(padding=(0, 2), expand=True)
        row.add_column(style="gql.metadata", width=command_width, no_wrap=True)
        row.add_column(ratio=1)
        row.add_row(Text(name), Text(description))
        blocks.append(row)
        if name == "scan":
            blocks.append(
                Padding(
                    Group(
                        Text("Common options", style="gql.section"),
                        _common_scan_options(),
                    ),
                    (1, 0, 0, 2),
                )
            )
    _render_help_rows(
        console,
        Panel(Group(*blocks), title="Commands", title_align="left", border_style="dim"),
    )
    # Root help follows Typer's title-case help layout, separate from scan headings.
    console.print()
    console.print("Quick Start", style="gql.section")
    for command in (
        "gqlsleuth scan https://example.com",
        "gqlsleuth scan https://example.com --mode active",
        "gqlsleuth scan https://example.com --ai",
        "gqlsleuth scan https://example.com -f html -o ./reports",
    ):
        _render_help_rows(console, Text(command, style="gql.metadata"))

    console.print()
    _render_help_rows(
        console,
        Text.assemble("Run ", ("gqlsleuth scan --help", "gql.metadata"), " for all scan options."),
    )


def _common_scan_options() -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="gql.metadata", overflow="fold")
    table.add_column(ratio=1)
    for option, description in (
        ("--mode", "safe | active"),
        ("-f, --format", "json | markdown | html; comma-separated or repeated"),
        ("-o, --output", "Report output directory"),
        ("--ai", "Optional local Ollama/qwen3:8b interpretation"),
        ("-v, --verbose", "Detailed console output"),
        ("-H, --header", "Target HTTP header; repeatable"),
        ("--auth-context", "2–3 named SAFE contexts; repeatable"),
        ("--timeout", "Target request timeout in seconds"),
        ("--proxy", "Explicit HTTP(S) target proxy"),
        ("--verify-tls / --no-verify-tls", "Target TLS verification"),
    ):
        table.add_row(Text(option), Text(description))
    return table


def _render_help_rows(console: Console, content: Text | Table | Panel) -> None:
    # Rich lays out/wraps content; remove only trailing cell padding or wrap whitespace.
    for line in console.render_lines(content, pad=False):
        text = Text.assemble(*((segment.text, segment.style or "") for segment in line))
        text.rstrip()
        console.print(text, soft_wrap=True)


def _status(value: str) -> Text:
    return status_text(value.upper())


def _table(*columns: str) -> Table:
    # Structural spacing belongs to the renderer, not invisible top/bottom table edges.
    return Table(
        *columns, box=box.SIMPLE, show_edge=False, header_style="gql.heading", padding=(0, 1)
    )


def _section(console: Console, title: str) -> None:
    console.print()
    console.print(_heading_text(title), style="gql.section", markup=False)


def _heading_text(title: str) -> str:
    """Uppercase structure only; tester-defined context labels retain their exact casing."""
    prefix, separator, context = title.partition("Context: ")
    return prefix.upper() + separator.upper() + context if separator else title.upper()


def _major_section(console: Console, title: str) -> None:
    """Width-aware navigation for completed output, not individual operations or consent."""
    console.print()
    console.rule(style="gql.secondary")
    console.print(_heading_text(title), style="gql.section", markup=False)


def _endpoint_heading(console: Console, endpoint: str) -> None:
    console.print()
    console.print(Text.assemble(("Endpoint: ", "gql.heading"), (endpoint, "gql.metadata")))
    console.print()


def _render_table(console: Console, table: Table) -> None:
    console.print()
    console.print(table)


def render_error(console: Console, message: str, *, label: str = "Error") -> None:
    console.print(Text.assemble((f"{label}: ", "gql.error"), capability_wording(message)))


def render_scan_header(console: Console, version: str) -> None:
    """Identify the installed tool before any scan warnings, work, or interaction."""
    console.print(
        Panel(
            Text.assemble(
                ("GQLSleuth", "gql.section"),
                f" {version}\n",
                ("Author: Tomás Ortiz", "gql.secondary"),
            ),
            border_style="gql.metadata",
            expand=False,
            padding=(0, 1),
            safe_box=True,
        )
    )


class ScanActivity:
    """Callable progress update with a scoped pause for main-thread redirect consent."""

    def __init__(self, update: Callable[[str], None], status: Status | None = None) -> None:
        self._update = update
        self._status = status
        self.active = True

    def __call__(self, message: str) -> None:
        self._update(message)

    @contextmanager
    def paused(self) -> Iterator[None]:
        status = self._status if self.active else None
        if status is not None:
            status.stop()
        try:
            yield
        finally:
            if status is not None:
                status.start()


@contextmanager
def activity_status(console: Console, message: str) -> Iterator[ScanActivity]:
    """Animate only on terminals, and always stop before subsequent output or prompts."""
    if not console.is_terminal:
        console.print(message, markup=False)
        activity = ScanActivity(lambda updated: console.print(updated, markup=False))
        try:
            yield activity
        finally:
            activity.active = False
        return
    # ASCII frames also work on legacy Windows terminals. Rich removes the transient
    # status on exit, including when the workflow raises a controlled error.
    with console.status(Text(message), spinner="line", spinner_style="gql.metadata") as status:
        activity = ScanActivity(lambda updated: status.update(Text(updated)), status)
        try:
            yield activity
        finally:
            activity.active = False


def render_redirect_notice(console: Console, notice: RedirectNotice) -> None:
    """Explain destination AND credential consent using origins/booleans only."""
    _section(console, "Cross-origin redirect")
    console.print(Text(f"Original origin: {notice.source}", style="gql.metadata"))
    console.print(Text(f"Redirected origin: {notice.destination}", style="gql.metadata"))
    changed = [
        label
        for label, left, right in (
            ("scheme", notice.source.scheme, notice.destination.scheme),
            ("hostname", notice.source.host, notice.destination.host),
            ("port", notice.source.port, notice.destination.port),
        )
        if left != right
    ]
    console.print(Text("The redirect changes the " + ", ".join(changed) + "."))
    console.print(
        "Approval also authorizes forwarding this request context's configured credentials "
        "and custom headers, including tokens, explicit Cookies and eligible managed cookies. "
        "GraphQL bodies and variables may also be forwarded. Ensure the destination is "
        "authorized for testing.",
        markup=False,
    )
    console.print(
        "Request headers/cookies are present."
        if notice.has_configured_headers or notice.has_cookies
        else "No configured headers or eligible cookies are present on this request.",
        style="gql.secondary",
    )
    if notice.source.scheme == "https" and notice.destination.scheme == "http":
        console.print(
            "WARNING: This redirect changes HTTPS to unencrypted HTTP. Approval may transmit "
            "credentials and GraphQL request data without TLS protection.",
            style="gql.warning",
        )


def render_active_gate(console: Console) -> None:
    _major_section(console, "ACTIVE Validation")
    console.print(
        "ACTIVE mode: use only against systems you are authorized to test.", style="gql.warning"
    )


def _diagnostic_url(url: str) -> str:
    """Omit credentials and query values from displayed transport addresses."""
    parts = urlsplit(url)
    return parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1], query="", fragment="").geturl()


def _http_diagnostic(response: HttpResponse, fallback: str) -> str:
    if response.status_code >= 400:
        try:
            phrase = HTTPStatus(response.status_code).phrase
        except ValueError:
            phrase = ""
        return f"HTTP {response.status_code} {phrase}".rstrip()
    if 300 <= response.status_code < 400:
        return f"HTTP {response.status_code} redirect response"
    content_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if content_type == "text/html" or response.body.lstrip().lower().startswith(
        (b"<!doctype html", b"<html")
    ):
        return "HTML response instead of GraphQL JSON"
    try:
        payload = decode_response_json(response.body)
    except (ValueError, RecursionError):
        return (
            "Invalid JSON response"
            if not content_type or "json" in content_type
            else "Unexpected content type"
        )
    if isinstance(payload, dict) and payload.get("errors"):
        return "GraphQL response contains errors"
    return fallback


def _render_scan_diagnostics(
    console: Console, result: SafeExecutionScanResult, *, verbose: bool
) -> None:
    introspection = result.query_generation.operation_analysis.schema_scan.introspection
    detection = introspection.detection
    by_url = {item.candidate_url: item for item in detection.detections}
    failures: list[tuple[str, str, HttpResponse | None, str, str | None]] = []
    for probe in detection.discovery.probes:
        confirmed = by_url.get(probe.candidate_url)
        if confirmed and confirmed.confidence in {
            ConfidenceLevel.CONFIRMED,
            ConfidenceLevel.PROBABLE,
        }:
            continue
        failures.append(
            (
                "Discovery GET",
                probe.candidate_url,
                probe.response,
                _http_diagnostic(probe.response, "Endpoint was not recognized as GraphQL")
                if probe.response
                else probe.error_message or "No HTTP response received",
                probe.error_type,
            )
        )
        if confirmed and confirmed.post_probe_required:
            response = confirmed.post_response
            failures.append(
                (
                    "Discovery POST",
                    probe.candidate_url,
                    response,
                    _http_diagnostic(response, "Endpoint was not recognized as GraphQL")
                    if response
                    else confirmed.post_error_message or "No HTTP response received",
                    confirmed.post_error_type,
                )
            )
    for item in introspection.introspections:
        for stage, classified, response, error_type, error_message in (
            (
                "Introspection POST",
                item.minimal_result,
                item.minimal_response,
                item.minimal_error_type,
                item.minimal_error_message,
            ),
            (
                "Full schema POST",
                item.full_result,
                item.full_response,
                item.full_error_type,
                item.full_error_message,
            ),
            (
                "Reduced schema POST",
                item.reduced_result,
                item.reduced_response,
                item.reduced_error_type,
                item.reduced_error_message,
            ),
        ):
            if (
                not verbose
                and stage != "Introspection POST"
                and item.schema_retrieval_status.value in {"retrieved", "partial"}
            ):
                continue
            if classified is not None and classified.status.value != "enabled":
                label = classified.status.value.replace("_", " ").capitalize()
                detail = _http_diagnostic(response, label) if response else error_message or label
                if response:
                    detail = f"{label} · {detail}" if detail != label else label
                failures.append((stage, item.endpoint, response, detail, error_type))
    if not failures:
        return
    _section(console, "Scan Diagnostics")
    if not verbose:
        for (stage, detail), count in Counter(
            (stage, detail) for stage, _, _, detail, _ in failures
        ).items():
            multiple = f" ({count} attempts)" if count > 1 else ""
            console.print(Text(f"{stage}: {detail}{multiple}"))
        return
    for stage, url, response, detail, error_type in failures:
        console.print(Text(f"{stage} {_diagnostic_url(url)}: {detail}"))
        if response:
            console.print(
                Text(
                    f"HTTP {response.status_code} · "
                    f"Final URL: {_diagnostic_url(response.final_url)}"
                    f" · Redirects: {response.redirect_count}"
                )
            )
        else:
            console.print(Text(f"No HTTP response · {error_type or 'Unclassified failure'}"))


def _recovered_root_fields(recovery: ProgressiveRecoveryResult) -> Iterator[tuple[str, str]]:
    if recovery.catalogue:
        fields = {item.name: item.field_names for item in recovery.types}
        for role, root_name in recovery.catalogue.roots:
            for name in fields.get(root_name or "") or ():
                yield role.removesuffix("Type"), name


def _mutation_safety(name: str, decision: MutationDecision | None) -> MutationDecision | None:
    if decision is not None:
        return decision
    return MutationDecision.BLOCKED_SAFETY if destructive_tokens(name) else None


def blocked_mutation_count(
    result: SafeExecutionScanResult, preview: ActiveMutationPreviewResult | None
) -> int:
    """Count unique discovered Mutations with the inventory's safety classification."""
    analysis = result.query_generation.operation_analysis
    discovered = {
        (operation.endpoint, operation.name)
        for endpoint in analysis.endpoints
        for operation in endpoint.operations
        if operation.kind is OperationKind.MUTATION
    }
    for probe in analysis.schema_scan.introspection.introspections:
        if probe.progressive:
            discovered.update(
                (probe.endpoint, name)
                for kind, name in _recovered_root_fields(probe.progressive)
                if kind == "mutation"
            )
    decisions = (
        {
            (candidate.generated_mutation.endpoint, candidate.generated_mutation.operation_name): (
                candidate.decision
            )
            for candidate in preview.candidates
        }
        if preview is not None
        else {}
    )
    return sum(
        _mutation_safety(name, decisions.get((endpoint, name))) is MutationDecision.BLOCKED_SAFETY
        for endpoint, name in discovered
    )


def render_scan_intro(
    console: Console,
    result: SafeExecutionScanResult,
    *,
    preview: ActiveMutationPreviewResult | None = None,
    verbose: bool = False,
) -> dict[tuple[str, str, str], str]:
    """Render the shared SAFE/ACTIVE overview and every retained root field once."""
    from gqlsleuth.rules.loader import load_bundled_rules
    from gqlsleuth.rules.operation_analysis import subscription_interests

    analysis = result.query_generation.operation_analysis
    schema_scan = analysis.schema_scan
    introspection = schema_scan.introspection
    discovery = introspection.detection.discovery
    console.print(Text("Target: " + discovery.target.original_url, style="gql.metadata"))
    console.print("Mode: " + discovery.mode.value.upper())
    endpoints = tuple(
        dict.fromkeys(
            item.candidate_url
            for item in introspection.detection.detections
            if item.confidence in {ConfidenceLevel.CONFIRMED, ConfidenceLevel.PROBABLE}
        )
    )
    for endpoint in endpoints:
        console.print(Text("GraphQL endpoint: " + endpoint, style="gql.metadata"))
    for note in discovery_scope_notes(discovery.target, discovery.evidence):
        if verbose or "scope" in note.lower():
            console.print(Text(note), style="gql.secondary")

    _major_section(console, "GraphQL Overview")
    schemas = {item.endpoint: item for item in schema_scan.schemas if item.success}
    probes = {item.endpoint: item for item in introspection.introspections}
    if not endpoints:
        console.print("No confirmed or probable GraphQL endpoints.", style="gql.secondary")
    for endpoint in endpoints:
        if len(endpoints) > 1:
            _endpoint_heading(console, endpoint)
        probe = probes.get(endpoint)
        schema = schemas.get(endpoint)
        summary = schema.summary if schema else None
        rows = Table.grid(padding=(0, 2))
        rows.add_row(
            "Introspection",
            _status(probe.minimal_result.status.value) if probe else Text("Not assessed"),
        )
        if probe:
            rows.add_row("Schema retrieval", _status(probe.schema_retrieval_status.value))
        if summary:
            for label, count in (
                ("Queries", summary.query_field_count),
                ("Mutations", summary.mutation_field_count),
                ("Subscriptions", summary.subscription_field_count),
            ):
                qualifier = (
                    " (partial coverage)"
                    if schema and schema.schema_retrieval_status.value == "partial"
                    else ""
                )
                rows.add_row(label, str(count) + qualifier)
        else:
            rows.add_row("Operation counts", "Not available")
        console.print(rows)
        if probe and probe.progressive:
            console.print(
                Text(f"Recovery: PROGRESSIVE · {probe.progressive.summary}"),
                style="gql.secondary",
            )
        elif probe and probe.schema_retrieval_summary:
            console.print(Text(probe.schema_retrieval_summary), style="gql.secondary")
    _render_scan_diagnostics(console, result, verbose=verbose)

    _major_section(console, "Discovered Operations")
    identifiers = {
        (item.endpoint, "query", item.operation_name): f"Q{index}"
        for index, item in enumerate(result.executions, 1)
    }
    candidates = (
        {
            (item.generated_mutation.endpoint, item.generated_mutation.operation_name): (
                index,
                item,
            )
            for index, item in enumerate(preview.candidates, 1)
        }
        if preview
        else {}
    )
    identifiers.update(
        {
            (endpoint, "mutation", name): f"M{index}"
            for (endpoint, name), (index, _) in candidates.items()
        }
    )
    counts = Counter(query=len(result.executions), mutation=len(candidates))
    skipped_queries = {
        (item.endpoint, item.operation_name): item.status.value
        for item in result.executions
        if item.status in {QueryExecutionStatus.SKIPPED_SAFETY, QueryExecutionStatus.SKIPPED_LIMIT}
    }
    operations = {item.endpoint: item.operations for item in analysis.endpoints}
    rules = (
        load_bundled_rules()
        if any(entry.schema and entry.schema.subscription_root for entry in schemas.values())
        else None
    )
    shown = False
    ranks: dict[InterestPriority | None, int] = {
        priority: rank for priority, rank in PRIORITY_RANK.items()
    }
    ranks[None] = len(PRIORITY_RANK)
    for endpoint in endpoints:
        entries: dict[tuple[str, str], tuple[InterestPriority | None, int]] = {
            (operation.kind.value, operation.name): (operation.priority, operation.interest_score)
            for operation in operations.get(endpoint, ())
        }
        schema = schemas.get(endpoint)
        if rules and schema and schema.schema:
            entries.update(
                {
                    ("subscription", name): (priority, score)
                    for name, priority, score in subscription_interests(schema.schema, rules)
                }
            )
        probe = probes.get(endpoint)
        recovery = probe.progressive if probe else None
        if recovery:
            for kind, name in _recovered_root_fields(recovery):
                entries.setdefault((kind, name), (None, 0))
        if not entries:
            continue
        shown = True
        if len(endpoints) > 1:
            _endpoint_heading(console, endpoint)
        table = _table("ID", "Type", "Operation", "Review Interest", "Safety")
        ordered = sorted(
            entries,
            key=lambda key: (
                ranks[entries[key][0]],
                -entries[key][1],
                key[0],
                key[1].casefold(),
                key[1],
            ),
        )
        for kind, name in ordered:
            priority, _ = entries[kind, name]
            key = (endpoint, kind, name)
            if key not in identifiers:
                counts[kind] += 1
                identifiers[key] = f"{kind[0].upper()}{counts[kind]}"
            identifier = identifiers[key]
            choice = candidates.get((endpoint, name)) if kind == "mutation" else None
            safety = "-"
            if kind == "mutation":
                decision = _mutation_safety(name, choice[1].decision if choice else None)
                if decision is not None:
                    safety = decision.value
            elif kind == "query" and (endpoint, name) in skipped_queries:
                safety = skipped_queries[endpoint, name]
            priority_text = priority_label(priority, compact=True) if priority else Text("-")
            safety_text = _status(safety) if safety != "-" else Text("-")
            if console.width < 65:
                parts = [Text(f"{identifier} {kind.title()} {name}"), priority_text]
                if safety != "-":
                    parts.append(safety_text)
                console.print(Text(" · ").join(parts))
                continue
            table.add_row(
                Text(identifier),
                Text(kind.title()),
                Text(name),
                priority_text,
                safety_text,
            )
        if console.width >= 65:
            console.print(table)
    if not shown:
        console.print("No root operations were retained.", style="gql.secondary")
    return identifiers


def render_pre_active_context(
    console: Console,
    result: SafeExecutionScanResult,
    *,
    requested_groups: tuple[str, ...] = (),
) -> None:
    """Compatibility entry point for rendering retained ACTIVE context."""
    schema_scan = result.query_generation.operation_analysis.schema_scan
    if schema_scan.introspection.detection.discovery.mode is ScanMode.ACTIVE:
        render_scan_intro(console, result, verbose=True)
        if requested_groups:
            console.print(Text("Requested ACTIVE groups: " + ", ".join(requested_groups)))


def render_state_warning(console: Console) -> None:
    console.print()
    console.print(
        Panel(
            "WARNING: These operations may modify application state.",
            border_style="gql.warning",
            padding=(0, 1),
        )
    )


def render_scan(
    console: Console, result: SafeExecutionScanResult, *, verbose: bool = False
) -> None:
    generation = result.query_generation
    analysis = generation.operation_analysis
    schema_scan = analysis.schema_scan
    introspection = schema_scan.introspection
    discovery = introspection.detection.discovery
    overview = Table.grid(padding=(0, 2))
    overview.add_row("Target", Text(discovery.target.original_url, style="gql.metadata"))
    overview.add_row("Mode", Text(discovery.mode.value.upper(), style="gql.heading"))
    console.print(Panel(overview, title="GQLSleuth", border_style="gql.metadata"))
    for note in discovery_scope_notes(discovery.target, discovery.evidence):
        console.print(Text(note), style="gql.secondary")
    introspections = {item.endpoint: item for item in introspection.introspections}
    schemas = {item.endpoint: item for item in schema_scan.schemas}
    analyses = {item.endpoint: item for item in analysis.endpoints}
    if not introspection.detection.detections:
        console.print("No GraphQL detection results retained.", style="gql.warning")
    for detected in introspection.detection.detections:
        console.print(
            Text.assemble(("Endpoint: ", "gql.heading"), (detected.candidate_url, "gql.metadata"))
        )
        console.print(Text.assemble("GraphQL: ", _status(detected.confidence.value)))
        if verbose:
            console.print(detected.reason, markup=False)
        probe = next(
            (item for item in discovery.probes if item.candidate_url == detected.candidate_url),
            None,
        )
        if probe and probe.error_type:
            render_error(console, probe.error_message or probe.error_type, label="Discovery")
        if detected.post_error_type:
            render_error(
                console, detected.post_error_message or detected.post_error_type, label="Detection"
            )
        tested = introspections.get(detected.candidate_url)
        if tested:
            console.print(
                Text.assemble("Introspection: ", _status(tested.minimal_result.status.value))
            )
            console.print(
                Text.assemble("Schema retrieval: ", _status(tested.schema_retrieval_status.value))
            )
            if verbose or tested.status.value != "enabled":
                console.print(tested.schema_retrieval_reason or tested.reason, markup=False)
        else:
            console.print("Introspection: not attempted", style="gql.secondary")
        schema = schemas.get(detected.candidate_url)
        if schema:
            _render_schema(console, schema, verbose=verbose)
        else:
            console.print("Schema: not parsed", style="gql.secondary")
        endpoint_analysis = analyses.get(detected.candidate_url)
        if endpoint_analysis:
            _render_analysis(console, endpoint_analysis, verbose=verbose)
        if generation.security_review is not None:
            render_security_review(
                console,
                generation.security_review,
                endpoint=detected.candidate_url,
                follow_ups=object_lookup_follow_ups(
                    generation.security_review,
                    {
                        url: item.schema
                        for url, item in schemas.items()
                        if item.success and item.schema is not None
                    },
                )
                if verbose
                else (),
                verbose=verbose,
            )
        from gqlsleuth.presentation.sensitive_input import render_sensitive_review

        render_sensitive_review(
            console,
            tuple(
                item
                for item in generation.sensitive_input_review
                if item.endpoint == detected.candidate_url
            ),
            verbose=verbose,
        )
        queries = tuple(
            item for item in generation.queries if item.endpoint == detected.candidate_url
        )
        if queries:
            _render_queries(console, queries, verbose=verbose)
        executions = tuple(
            item for item in result.executions if item.endpoint == detected.candidate_url
        )
        if executions:
            _render_executions(console, executions, verbose=verbose)
    console.print(
        "Review priorities are not vulnerability severities or vulnerability confirmation. "
        "Execution success is not proof of a vulnerability.",
        style="gql.secondary",
    )


def _render_schema(console: Console, result: EndpointSchemaResult, *, verbose: bool) -> None:
    if not result.success or result.summary is None:
        render_error(
            console, result.error_message or "Unknown parsing error.", label="Schema FAILED"
        )
        return
    summary = result.summary
    console.print(Text.assemble("Schema: ", _status("parsed")))
    table = _table("Types", "Queries", "Mutations", "Subscriptions")
    table.add_row(
        str(summary.total_type_count),
        str(summary.query_field_count),
        str(summary.mutation_field_count),
        str(summary.subscription_field_count),
    )
    _render_table(console, table)
    if verbose:
        for label, root in (
            ("Query", summary.query_root),
            ("Mutation", summary.mutation_root),
            ("Subscription", summary.subscription_root),
        ):
            if root is not None:
                console.print(f"{label} root: {root}", markup=False)


def _render_analysis(
    console: Console, result: EndpointOperationAnalysisResult, *, verbose: bool
) -> None:
    _section(console, "Operation Review Candidates")
    if not result.success:
        render_error(
            console, result.error_message or "Unknown analysis error.", label="Analysis FAILED"
        )
        return
    candidates = result.review_candidates
    console.print(
        f"{len(result.operations)} root operation(s); "
        f"{len(candidates)} operation review candidate(s)."
    )
    if not candidates:
        console.print(
            "No operations matched the bundled security-interest rules.", style="gql.secondary"
        )
        return
    visible = candidates if verbose else candidates[:10]
    table = _table("Interest", "Kind", "Operation", "Score")
    for item in visible:
        table.add_row(
            priority_label(item.priority, compact=True),
            Text(item.kind.value.title()),
            Text(item.name),
            str(item.interest_score),
        )
    _render_table(console, table)
    if len(visible) < len(candidates):
        console.print(
            f"... {len(candidates) - len(visible)} additional operation review candidate(s); "
            "use --verbose or a report for details.",
            style="gql.secondary",
        )
    if verbose:
        for item in visible:
            console.print()
            console.print(
                Text.assemble(
                    priority_label(item.priority),
                    f" [{item.kind.value}] {item.name} - interest score {item.interest_score}",
                )
            )
            console.print(
                "Categories: " + ", ".join(category_label(c.value) for c in item.categories),
                markup=False,
            )
            for match in item.matched_rules:
                console.print(
                    rule_explanation(match),
                    markup=False,
                )


def _render_queries(
    console: Console, results: tuple[QueryGenerationResult, ...], *, verbose: bool
) -> None:
    _section(console, "Generated Queries")
    generated = sum(item.success for item in results)
    console.print(
        f"{generated}/{len(results)} generated; {len(results) - generated} generation failures."
    )
    if not verbose:
        return
    for item in results:
        console.print()
        console.print(Text(item.operation_name, style="gql.heading"))
        if not item.success:
            render_error(
                console,
                item.failure_reason or "Unknown generation error.",
                label="Generation FAILED",
            )
            continue
        _document(console, item.query_text or "")
        if item.variables:
            console.print("Variables: " + dumps(item.variables, sort_keys=True), markup=False)
        for note in item.manual_adjustments:
            console.print("Note: " + note, markup=False, style="gql.warning")


def _render_executions(
    console: Console, results: tuple[QueryExecutionResult, ...], *, verbose: bool
) -> None:
    _section(console, "Query Execution")
    console.print(SUCCESS_NOTICE, style="gql.secondary")
    null_count = sum(
        bool(
            item.attempted
            and item.response
            and success_with_null_data(item.status, item.response.body)
        )
        for item in results
    )
    if null_count:
        console.print(
            f"{null_count} SUCCESS response(s) contained top-level GraphQL data: null; "
            "meaningful application data was not established.",
            style="gql.secondary",
        )
    counts = Counter(item.status for item in results)
    console.print(
        f"Attempted {sum(item.attempted for item in results)}; "
        f"Success {counts[QueryExecutionStatus.SUCCESS]}; "
        f"GraphQL errors {counts[QueryExecutionStatus.GRAPHQL_ERROR]}"
    )
    console.print(
        f"Safety skips {counts[QueryExecutionStatus.SKIPPED_SAFETY]}; "
        f"Limit skips {counts[QueryExecutionStatus.SKIPPED_LIMIT]}"
    )
    for status in (
        QueryExecutionStatus.HTTP_ERROR,
        QueryExecutionStatus.INVALID_RESPONSE,
        QueryExecutionStatus.NETWORK_FAILURE,
    ):
        if counts[status]:
            console.print(Text.assemble(_status(status.value), f": {counts[status]}"))
    noteworthy = tuple(item for item in results if item.status is not QueryExecutionStatus.SUCCESS)
    visible = results if verbose else noteworthy[:5]
    if visible:
        table = _table("Operation", "Outcome", "HTTP")
        for item in visible:
            table.add_row(
                Text(item.operation_name),
                _status(item.status.value),
                str(item.response.status_code) if item.response else "-",
            )
        _render_table(console, table)
    if verbose:
        for item in results:
            if item.attempted:
                _render_execution_response(
                    console,
                    item.operation_name,
                    item.status.value,
                    item.response,
                    error_message=item.error_message,
                )
            else:
                console.print(
                    f"{item.operation_name}: {execution_reason(item.reason)}", markup=False
                )
    elif len(noteworthy) > len(visible):
        console.print(
            f"... {len(noteworthy) - len(visible)} additional outcomes; use --verbose or a report.",
            style="gql.secondary",
        )


def _document(console: Console, document: str) -> None:
    console.print(
        Syntax(document, "graphql", theme="ansi_dark", background_color="default", word_wrap=True)
    )


def render_mutations(
    console: Console,
    candidates: tuple[tuple[int, MutationPreview], ...],
    *,
    title: str,
    prefix: str = "",
) -> None:
    """Group endpoints in first-seen order without changing any candidate index."""
    _section(console, title)
    seen_notes: set[str] = set()
    if any(candidate.selectable for _, candidate in candidates):
        console.print("Placeholder values may require manual adjustment.", style="gql.warning")
    groups: dict[str, list[tuple[int, MutationPreview]]] = {}
    for index, candidate in candidates:
        groups.setdefault(candidate.generated_mutation.endpoint, []).append((index, candidate))
    for group_index, (endpoint, entries) in enumerate(groups.items()):
        if group_index:
            console.print()
        console.print(Text.assemble("Endpoint: ", (endpoint, "gql.metadata")))
        for position, (index, candidate) in enumerate(entries):
            if position:
                console.print()
            render_mutation(console, index, candidate, seen_notes=seen_notes, prefix=prefix)


def render_mutation(
    console: Console,
    index: int,
    candidate: MutationPreview,
    *,
    seen_notes: set[str] | None = None,
    prefix: str = "",
) -> None:
    """Always show complete authorization-relevant artifacts, independent of verbosity."""
    artifact = candidate.generated_mutation
    priority = priority_label(artifact.operation.priority)
    label = (
        priority if candidate.selectable else _status(candidate.decision.value.replace("_", " "))
    )
    console.print(
        Text.assemble(f"[{prefix}{index}] ", label, (f" {artifact.operation_name}", "gql.heading"))
    )
    if not candidate.selectable:
        console.print(Text.assemble("Priority: ", priority))
    console.print(
        "Categories: "
        + ", ".join(category_label(item.value) for item in artifact.operation.categories),
        markup=False,
    )
    if not candidate.selectable:
        console.print(candidate.reason, markup=False, style="gql.warning")
        return
    _document(console, artifact.query_text or "")
    console.print("Variables: " + dumps(artifact.variables, sort_keys=True), markup=False)
    if seen_notes is None:
        console.print("Placeholder values may require manual adjustment.", style="gql.warning")
        seen_notes = set()
    for note in artifact.manual_adjustments:
        if note not in seen_notes:
            console.print("Warning: " + note, markup=False, style="gql.warning")
            seen_notes.add(note)


def render_active_execution(
    console: Console,
    result: ActiveExecutionScanResult,
    *,
    verbose: bool = False,
    prefix: str = "",
) -> None:
    attempted = tuple(item for item in result.executions if item.attempted)
    statuses = Counter(item.status for item in attempted)
    _section(console, "Mutation Execution")
    if verbose:
        console.print(SUCCESS_NOTICE, style="gql.secondary")
    summary = Text(f"{len(attempted)} executed")
    for status in QueryExecutionStatus:
        if statuses[status]:
            summary.append(f", {statuses[status]} ")
            summary.append(_status(status.value))
    console.print(summary)
    if any(item.decision is MutationDecision.DECLINED for item in result.executions):
        console.print("Batch confirmation declined.", style="gql.warning")
    multiple_endpoints = (
        len({entry.preview.generated_mutation.endpoint for entry in result.executions}) > 1
    )
    indices = {
        (candidate.generated_mutation.endpoint, candidate.generated_mutation.operation_name): index
        for index, candidate in enumerate(result.preview.candidates, 1)
    }
    for index, item in enumerate(result.executions, 1):
        artifact = item.preview.generated_mutation
        index = indices.get((artifact.endpoint, artifact.operation_name), index)
        operation = f"[{prefix}{index}] {artifact.operation_name}"
        if multiple_endpoints:
            operation += f" ({artifact.endpoint})"
        if item.attempted:
            _render_execution_response(
                console,
                operation,
                item.status.value if item.status else "Not recorded",
                item.response,
                duration_seconds=item.response.duration_seconds
                if verbose and item.response
                else None,
                error_message=item.error_message,
                compact=not verbose,
            )
            if (
                item.status is QueryExecutionStatus.GRAPHQL_ERROR
                and "required positional argument" in item.reason.casefold()
            ):
                _render_mutation_argument_diagnostic(
                    console, result.safe_execution, artifact.endpoint, artifact.operation_name
                )
        elif item.selected and item.decision is not MutationDecision.DECLINED:
            outcome = item.status.value if item.status is not None else item.decision.value
            console.print(Text.assemble(operation + ": ", _status(outcome)))


def _render_mutation_argument_diagnostic(
    console: Console, safe: SafeExecutionScanResult, endpoint: str, operation: str
) -> None:
    """Show the retained schema when the server reports a resolver argument error."""
    schemas = safe.query_generation.operation_analysis.schema_scan.schemas
    schema = next((item.schema for item in schemas if item.endpoint == endpoint), None)
    root = schema.type_named(schema.mutation_root) if schema and schema.mutation_root else None
    field = next((item for item in root.fields if item.name == operation), None) if root else None
    if field is None:
        return
    declarations = ", ".join(
        f"{item.name}: {item.type.render()}"
        + (" (has default)" if item.default_value is not None else "")
        for item in field.arguments[:8]
    )
    if len(field.arguments) > 8:
        declarations += f" and {len(field.arguments) - 8} more"
    console.print(Text("Retained schema arguments: " + (declarations or "none")))
    console.print("The server reported missing resolver arguments. Check its resolver signature.")


def _render_execution_response(
    console: Console,
    operation: str,
    status: str,
    response: HttpResponse | None,
    *,
    duration_seconds: float | None = None,
    error_message: str | None = None,
    compact: bool = False,
) -> None:
    console.print()
    if compact:
        console.print(Text(operation, style="gql.heading"))
    else:
        console.print(Text.assemble((operation, "gql.heading"), " - ", _status(status)))
    view = present_response(
        response,
        status,
        duration_seconds=duration_seconds,
        max_body_bytes=(
            MAX_COMPACT_MUTATION_RESPONSE_BYTES if compact else MAX_HUMAN_RESPONSE_BODY_BYTES
        ),
    )
    if compact:
        http_status = str(view.http_status) if view.http_status is not None else "None"
        console.print(Text.assemble("Status: ", _status(status), f" | HTTP: {http_status}"))
    else:
        console.print("RESPONSE", style="gql.heading")
        console.print(Text("; ".join(f"{key}: {value}" for key, value in view.details)))
    if response and success_with_null_data(status, response.body):
        console.print("Response data: Null", style="gql.secondary")
        console.print(NULL_DATA_NOTICE, style="gql.secondary")
    if view.body is None:
        console.print("No HTTP response was received; no server response body is available.")
        if error_message:
            error = present_response_body(error_message.encode("utf-8"))
            console.print(Text(error.text or error.notice or ""))
    else:
        if view.body.notice:
            console.print(view.body.notice, style="gql.warning")
        if view.body.text:
            if compact:
                console.print("Response:", style="gql.response")
            syntax = (
                _json_response_syntax(console, view.body.text)
                if view.body.language == "json"
                else Syntax(
                    view.body.text,
                    view.body.language,
                    theme="ansi_dark",
                    background_color="default",
                    word_wrap=True,
                )
            )
            console.print(syntax)


def _json_response_syntax(console: Console, text: str) -> Syntax:
    """Reuse the verbose JSON theme without background padding in plain output."""
    background = None if console.color_system and not console.no_color else "default"
    return Syntax(text, "json", background_color=background, word_wrap=True)


def render_saved_query_response(
    console: Console, identifier: str, item: QueryExecutionResult, *, show_endpoint: bool
) -> None:
    """Display a retained SAFE Query result without executing it again."""
    _section(console, "Query Response")
    if show_endpoint:
        console.print(Text("Endpoint: " + item.endpoint, style="gql.metadata"))
    operation = f"[{identifier}] {item.operation_name}"
    if not item.attempted:
        console.print(Text(operation, style="gql.heading"))
        console.print(Text.assemble("Status: ", _status(item.status.value)))
        console.print("No HTTP response is available. The Query was not sent.")
        console.print(Text(item.reason))
        return
    _render_execution_response(
        console,
        operation,
        item.status.value,
        item.response,
        error_message=item.error_message or (item.reason if item.response is None else None),
        compact=True,
    )


def render_ai(
    console: Console,
    result: AIInterpretationResult,
    *,
    verbose: bool = False,
) -> None:
    if not verbose or result.status is AIAnalysisStatus.UNSTRUCTURED:
        _render_ai_summary(console, result)
        if verbose:
            _render_ai_usage(console, result)
        return
    _major_section(console, "AI-Assisted Interpretation")
    console.print(AI_NOTICE, markup=False, style="gql.secondary")
    console.print(f"Model: {result.model}", markup=False)
    if result.status is not AIAnalysisStatus.SUCCESS:
        console.print(
            f"AI assistance {result.status.value}: {result.error_message}",
            markup=False,
            style="gql.secondary" if result.status is AIAnalysisStatus.NOT_RUN else "gql.warning",
        )
        console.print("Deterministic scan completed normally.")
        _render_ai_usage(console, result)
        return
    console.print(Text.assemble("AI status: ", _status(result.status.value)))
    _render_ai_quality(console, result, verbose=True)
    interpretation = result.interpretation
    if interpretation is None:
        return
    _section(console, "Execution Summary (validated facts)")
    facts = _table("Scope", "Validated facts")
    facts.expand = True
    facts.columns[0].ratio = 1
    facts.columns[1].ratio = 3
    # Keep the canonical, validated summary clauses intact; do not ask AI to count or recount.
    for clause in (result.execution_summary or "Not recorded.").split(". "):
        scope, separator, values = clause.partition(": ")
        facts.add_row(
            Text(scope if separator else "Summary"), Text(values if separator else clause)
        )
    metadata = result.context_metadata
    facts.add_row(
        "Security policy facts",
        f"{metadata.deterministic_findings} Findings; "
        f"{metadata.policy_violations} violations; {metadata.policy_satisfied} satisfied; "
        f"{metadata.policy_unresolved} unresolved",
    )
    facts.add_row(
        "AI context",
        f"{metadata.security_facts_included} security facts supplied; "
        f"{metadata.security_facts_omitted} omitted; {metadata.serialized_bytes} bytes",
    )
    _render_table(console, facts)
    from gqlsleuth.ai.sections import interpretation_sections

    collections = interpretation_sections(result)
    usable_count = len(dict(collections).get("Operation Analysis", ()))
    console.print(
        "Operation interpretation scope: "
        f"{metadata.operations_included} considered; "
        f"{len(interpretation.operation_interpretations)} returned; "
        f"{usable_count} with usable text; "
        f"{metadata.operations_omitted} omitted from bounded context.",
        markup=False,
    )
    controls = tuple(
        f
        for f in result.references.security_facts
        if f.control_observed or f.evaluation == "satisfied"
    )
    if controls:
        _section(console, "Scoped Controls (deterministic facts)")
        table = _table("Reference", "Capability", "Observation")
        for fact in controls:
            table.add_row(
                fact.security_fact_ref,
                fact.capability.value,
                str(fact.control_kind or fact.evaluation or fact.outcome or "control_observed"),
            )
        _render_table(console, table)
    for title, entries in collections:
        if not entries:
            continue
        _section(console, "Operation Interpretations" if title == "Operation Analysis" else title)
        for index, entry in enumerate(entries):
            if index:
                console.print()
            if entry.title:
                console.print(Text(entry.title, style="gql.operation"))
            block_metadata = dict(entry.details)
            if "Review interest" in block_metadata:
                console.print(
                    Text.assemble(
                        style_priority_terms(
                            "Review interest: " + block_metadata.get("Review interest", "Unknown")
                        ),
                        " | Execution: ",
                        _status(block_metadata.get("Execution", "NOT_RECORDED")),
                    )
                )
                if "Categories" in block_metadata:
                    console.print(
                        Text("Categories: " + block_metadata["Categories"]), style="gql.secondary"
                    )
            else:
                for label, value in entry.details:
                    console.print(Text(f"{label}: {value}"), style="gql.secondary")
            for paragraph in entry.paragraphs:
                console.print(Text(paragraph))
            if entry.references:
                console.print(
                    Text("References: " + ", ".join(entry.references), style="gql.metadata"),
                    style="gql.secondary",
                )
    _render_ai_usage(console, result)


def _render_ai_usage(console: Console, result: AIInterpretationResult) -> None:
    from gqlsleuth.ai.sections import usage_rows

    _section(console, "AI Generation Metadata")
    table = _table("Metric", "Value")
    for label, value in usage_rows(result):
        table.add_row(label, value)
    _render_table(console, table)


def _render_ai_quality(console: Console, result: AIInterpretationResult, *, verbose: bool) -> None:
    from gqlsleuth.ai.sections import quality_summary_lines, quality_warning_description

    for line in quality_summary_lines(result, compact=not verbose):
        console.print(line, markup=False, style="gql.secondary")
    if verbose:
        for code in result.quality_warnings:
            console.print(quality_warning_description(code), markup=False, style="gql.secondary")
        from gqlsleuth.ai.sections import withholding_diagnostic_rows

        rows = withholding_diagnostic_rows(result)
        if rows:
            _section(console, "AI Withholding Diagnostics")
            console.print(
                "Heuristic validation categories, not proof of a specific model error. "
                "Entry indices are zero-based.",
                style="gql.secondary",
            )
            table = _table("Section / index", "Reference", "Field", "Rule codes")
            for row in rows[:MAX_HUMAN_INVENTORY_ITEMS]:
                if console.width < 80:
                    console.print(Text(f"{row[0]} / {row[2]}", style="gql.metadata"))
                    console.print(Text("Reference: " + row[1]))
                    console.print(Text("Rule codes: " + row[3]))
                else:
                    table.add_row(*(Text(value, overflow="fold") for value in row))
            if console.width >= 80:
                _render_table(console, table)
            if len(rows) > MAX_HUMAN_INVENTORY_ITEMS:
                console.print(
                    f"Showing {MAX_HUMAN_INVENTORY_ITEMS} of {len(rows)} field decisions. "
                    "Remaining diagnostics omitted from console output."
                )


def _render_ai_summary(console: Console, result: AIInterpretationResult) -> None:
    from gqlsleuth.ai.sections import interpretation_sections, visible_ai_prose

    _major_section(console, "AI-Assisted Summary")
    if result.status is AIAnalysisStatus.SUCCESS and result.interpretation is not None:
        interpretation = result.interpretation
        summary = visible_ai_prose(
            result, "summary_interpretation", 0, "text", interpretation.summary_interpretation.text
        )
        shown = {" ".join(summary.casefold().split())}
        if summary:
            console.print(Text(summary))
        operations = {item.operation: item for item in result.references.operations}
        context_order = {reference: index for index, reference in enumerate(operations)}
        names = Counter((item.kind.value, item.name) for item in operations.values())
        observations = [
            (
                "operation_interpretations",
                index,
                item.operation,
                item.interpretation,
                item.manual_follow_up,
            )
            for index, item in enumerate(interpretation.operation_interpretations)
        ]
        fact_operations = {
            fact.security_fact_ref: f"{fact.endpoint}/{fact.kind}/{fact.name}"
            for fact in result.references.security_facts
            if fact.endpoint and fact.kind and fact.name
        }
        for index, item in enumerate(interpretation.review_insights):
            references = set(item.operations)
            fact_refs = {fact_operations.get(ref, "") for ref in item.security_facts}
            references.update(fact_refs - {""} if references else fact_refs)
            if len(references) == 1 and (reference := next(iter(references))):
                observations.append(
                    (
                        "review_insights",
                        index,
                        reference,
                        item.interpretation,
                        item.manual_follow_up,
                    )
                )
        ranked = sorted(
            observations,
            key=lambda entry: (
                (PRIORITY_RANK[op.priority], context_order[entry[2]])
                if (op := operations.get(entry[2]))
                else (len(PRIORITY_RANK), len(context_order))
            ),
        )
        shown_operations: set[str] = set()
        for section, index, reference, interpretation_text, follow_up in ranked:
            if reference in shown_operations:
                continue
            endpoint, _, operation_label = reference.partition("/")
            kind, _, name = operation_label.partition("/")
            if not name:
                continue
            paragraphs = []
            for field, value in (
                ("interpretation", interpretation_text),
                ("manual_follow_up", follow_up),
            ):
                text = visible_ai_prose(result, section, index, field, value)
                normalized = " ".join(text.casefold().split())
                if text and normalized not in shown:
                    paragraphs.append(text)
                    shown.add(normalized)
            if not paragraphs:
                continue
            label = f"{kind.title()}: {name}"
            if names[kind, name] > 1:
                label += f" (Endpoint {endpoint.removeprefix('endpoint_')})"
            console.print()
            console.print(Text(label, style="gql.operation"))
            for paragraph in paragraphs:
                console.print(Text(paragraph))
            shown_operations.add(reference)
            if len(shown_operations) == 3:
                break
        if not (summary or shown_operations):
            for title, entries in interpretation_sections(result):
                if entries:
                    _section(console, title)
                    for entry in entries:
                        if entry.title:
                            style = (
                                "gql.operation" if title == "Operation Analysis" else "gql.heading"
                            )
                            console.print(Text(entry.title, style=style))
                        for paragraph in entry.paragraphs:
                            console.print(Text(paragraph))
        if shown_operations or summary:
            console.print()
    elif result.unstructured_text is not None:
        _section(console, "Unstructured AI response")
        text = visible_ai_prose(result, "unstructured", 0, "text", result.unstructured_text)
        console.print(Text(text))
        console.print()
    else:
        console.print(Text(result.error_message or "No usable AI interpretation."))
    console.print(
        Text.assemble(
            f"Model: {result.model} | AI status: ",
            _status(result.status.value)
            if result.status in {AIAnalysisStatus.SUCCESS, AIAnalysisStatus.UNSTRUCTURED}
            else status_text(result.status.value),
        )
    )
    if result.interpretation is not None or result.unstructured_text is not None:
        console.print(
            "Advisory AI interpretation. Verify against deterministic evidence.",
            style="gql.secondary",
        )


def render_reports(console: Console, paths: tuple[Path, ...]) -> None:
    _section(console, "Reports")
    table = Table.grid(padding=(0, 2))
    for path in paths:
        label = "Markdown" if path.suffix == ".md" else path.suffix[1:].upper()
        table.add_row(Text(label, style="gql.heading"), Text(str(path), overflow="fold"))
    console.print(table)


def render_differential(
    console: Console, result: DifferentialScanResult, *, verbose: bool = False
) -> None:
    _section(console, "Authorization Differential Review")
    candidates = present_differential(result.pairs)
    if len(candidates.endpoints) == 1:
        console.print(Text.assemble("Target endpoint: ", (candidates.endpoints[0], "gql.metadata")))
    else:
        console.print(Text.assemble("Target: ", (result.target.original_url, "gql.metadata")))
    console.print(Text("Contexts: " + ", ".join(item.name for item in result.contexts)))
    console.print(f"Pairs compared: {len(result.pairs)}")
    console.print(f"Review candidates: {sum(len(pair.candidates) for pair in result.pairs)}")
    console.print(DIFFERENTIAL_NOTICE, markup=False, style="gql.secondary")
    summary = _table("Context", "SAFE Query attempts", "SUCCESS", "Scan state")
    for context in result.contexts:
        executions = context.scan.executions if context.scan else ()
        summary.add_row(
            Text(context.name, style="gql.metadata"),
            str(sum(item.attempted for item in executions)),
            str(sum(item.status.value == "success" for item in executions)),
            "Completed" if context.scan else f"Failed: {context.error_code}",
        )
    _render_table(console, summary)
    rows = candidates.rows[: MAX_HUMAN_INVENTORY_ITEMS if verbose else 10]
    shown = len(rows)
    multiple = len(candidates.endpoints) > 1
    for endpoint, entries in endpoint_groups(rows, lambda row: row[-1] if multiple else None):
        if endpoint:
            console.print(Text("Endpoint: " + endpoint, style="gql.metadata"))
        table = _table(*(candidates.headers[:-1] if multiple else candidates.headers))
        for row in entries:
            table.add_row(
                *(
                    Text(value, style="gql.metadata" if index == 0 else "")
                    for index, value in enumerate(row[:-1] if multiple else row)
                )
            )
        _render_table(console, table)
    if len(candidates.rows) > shown:
        console.print(showing_notice(shown, len(candidates.rows), "differential candidates"))
    limitations = [(pair, item) for pair in result.pairs for item in pair.limitations]
    if limitations:
        console.print(
            f"Comparison limitations: {len(limitations)}. "
            "Missing observations do not establish absence."
        )
        cap = MAX_HUMAN_INVENTORY_ITEMS if verbose else 3
        for pair, item in limitations[:cap]:
            console.print(
                Text(f"{pair.context_a} <-> {pair.context_b}: {item.stage}: {item.reason}")
            )
        if len(limitations) > cap:
            console.print(showing_notice(cap, len(limitations), "comparison limitations"))
    console.print("Zero differential Mutations executed. Comparison added zero HTTP requests.")
    for context in result.contexts:
        if context.scan:
            from gqlsleuth.presentation.sensitive_input import render_sensitive_review

            render_sensitive_review(
                console,
                context.scan.query_generation.sensitive_input_review,
                verbose=verbose,
                context=context.name,
            )
        if context.scan and context.scan.query_generation.security_review is not None:
            schema_scan = context.scan.query_generation.operation_analysis.schema_scan
            render_security_review(
                console,
                context.scan.query_generation.security_review,
                context=context.name,
                follow_ups=object_lookup_follow_ups(
                    context.scan.query_generation.security_review,
                    {
                        item.endpoint: item.schema
                        for item in schema_scan.schemas
                        if item.success and item.schema is not None
                    },
                )
                if verbose
                else (),
                verbose=verbose,
            )


def render_security_review(
    console: Console,
    review: GraphQLSecurityReviewResult,
    *,
    endpoint: str | None = None,
    context: str | None = None,
    follow_ups: tuple[ObjectLookupFollowUpHint, ...] = (),
    verbose: bool = False,
) -> None:
    candidates = tuple(
        item for item in review.candidates if endpoint is None or item.endpoint == endpoint
    )
    limitations = tuple(
        item for item in review.limitations if endpoint is None or item.endpoint == endpoint
    )
    # Missing-schema information is already prominent in compact scan output.
    if not candidates and (not limitations or not review.analyzed_endpoints):
        return
    _section(console, "GraphQL Security Review")
    if context:
        console.print(Text("Context: " + context, style="gql.metadata"))
    console.print(f"{len(candidates)} structural review candidate(s).")
    console.print(review_wording(SECURITY_REVIEW_NOTICE), markup=False, style="gql.secondary")
    visible = candidates[: MAX_HUMAN_INVENTORY_ITEMS if verbose else 10]
    visible_limits = limitations[: MAX_HUMAN_INVENTORY_ITEMS if verbose else 3]
    endpoints = dict.fromkeys(
        [item.endpoint for item in visible] + [item.endpoint for item in visible_limits]
    )
    for group_endpoint in endpoints:
        entries = tuple(item for item in visible if item.endpoint == group_endpoint)
        _endpoint_heading(console, group_endpoint)
        table = _table("Type", "Subject", "Review")
        for item in entries:
            table.add_row(
                candidate_label(item.candidate_type),
                Text(item.subject),
                Text(candidate_summary(item)),
            )
        if entries:
            _render_table(console, table)
        if verbose:
            for item in entries:
                console.print()
                console.print(Text(item.subject, style="gql.metadata"))
                console.print(review_wording(item.deterministic_reason), markup=False)
                if item.related_operation:
                    console.print(priority_label(item.related_operation.priority))
                    console.print(
                        "Categories: "
                        + ", ".join(
                            category_label(category.value)
                            for category in item.related_operation.categories
                        ),
                        markup=False,
                    )
                for fact in candidate_facts(item):
                    console.print(fact, markup=False)
                console.print(
                    "Manual review: " + review_wording(item.review_guidance), markup=False
                )
                for hint in follow_ups:
                    if hint.endpoint == item.endpoint and item.subject == f"query {hint.operation}":
                        console.print("SUGGESTED FOLLOW-UP:", style="gql.section")
                        for label, command in follow_up_commands(hint):
                            console.print(Text(f"  {label}:"))
                            console.print(Text(f"    {command}", style="gql.metadata"))
                        console.print(Text(FOLLOW_UP_NOTICE), style="gql.secondary")
        for limitation in visible_limits:
            if limitation.endpoint == group_endpoint:
                console.print(Text(capability_wording(limitation.reason)), style="gql.secondary")
    if len(candidates) > len(visible):
        console.print(showing_notice(len(visible), len(candidates), "structural candidates"))
    if len(limitations) > len(visible_limits):
        console.print(showing_notice(len(visible_limits), len(limitations), "limitations"))
