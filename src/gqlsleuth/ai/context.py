"""Construct AI input from an explicit allowlist, without serializing scan objects."""

import json
import re
from collections import deque
from typing import Literal

from gqlsleuth.ai.identifiers import identifier as _identifier
from gqlsleuth.ai.models import (
    MAX_AI_OPERATIONS,
    MAX_CONTEXT_BYTES,
    AIContext,
    AIContextMetadata,
    AIOperation,
    AIOperationStructure,
    AISchemaSummary,
)
from gqlsleuth.ai.security_context import ordered_security_context
from gqlsleuth.application.active_execution import ActiveExecutionScanResult
from gqlsleuth.application.safe_execution import SafeExecutionScanResult
from gqlsleuth.domain.analysis import (
    PRIORITY_RANK,
    InterestPriority,
    OperationAnalysis,
    OperationCategory,
    OperationKind,
)
from gqlsleuth.domain.execution import QueryExecutionStatus
from gqlsleuth.domain.models import EvidenceType
from gqlsleuth.domain.schema import ParsedSchema, SchemaArgument, SchemaInputField
from gqlsleuth.graphql.response_json import response_json_object

_SECURITY_ROLES = frozenset(
    {
        OperationCategory.AUTHENTICATION,
        OperationCategory.AUTHORIZATION,
        OperationCategory.ADMINISTRATIVE_FUNCTIONALITY,
        OperationCategory.DEBUGGING,
        OperationCategory.SECRETS_AND_CREDENTIALS,
        OperationCategory.PERSONAL_INFORMATION,
        OperationCategory.PASSWORD_MANAGEMENT,
        OperationCategory.TOKENS_AND_SESSIONS,
        OperationCategory.USER_MANAGEMENT,
    }
)
_MISSING_ARGUMENTS = re.compile(r"\bmissing (?:\d+ )?required positional arguments?\b", re.I)


def _response_observation(
    status: QueryExecutionStatus | None, body: bytes
) -> Literal["non_null_data", "null_data", "resolver_missing_arguments"] | None:
    """Project a fixed label from retained data. Never return server text or values."""
    if status not in {QueryExecutionStatus.SUCCESS, QueryExecutionStatus.GRAPHQL_ERROR}:
        return None
    document = response_json_object(body)
    if document is None:
        return None
    if status is QueryExecutionStatus.GRAPHQL_ERROR:
        errors = document.get("errors")
        if isinstance(errors, list) and any(
            isinstance(item, dict)
            and isinstance(message := item.get("message"), str)
            and _MISSING_ARGUMENTS.search(message)
            for item in errors
        ):
            return "resolver_missing_arguments"
        return None
    if "data" in document:
        return "null_data" if document["data"] is None else "non_null_data"
    return None


def _operation_structure(
    schema: ParsedSchema | None, kind: OperationKind, name: str
) -> AIOperationStructure | None:
    """Project at most eight input paths (two object levels) and four direct list fields.

    Breadth-first schema order is stable. Path-local cycle protection permits shared input
    types under different arguments, while the path/entry bounds prevent expansion.
    Truncation means unknown remaining structure, never absent input or nested fields.
    """
    if schema is None:
        return None
    root_name = schema.query_root if kind is OperationKind.QUERY else schema.mutation_root
    root = schema.type_named(root_name) if root_name else None
    field = next((item for item in root.fields if item.name == name), None) if root else None
    if field is None:
        return None
    queue: deque[tuple[SchemaArgument | SchemaInputField, tuple[str, ...], tuple[str, ...]]] = (
        deque((argument, (), ()) for argument in field.arguments[:9])
    )
    truncated = len(field.arguments) > 8
    paths: list[tuple[str, ...]] = []
    while queue and len(paths) < 8:
        item, parent, seen = queue.popleft()
        if _identifier(item.name) is None:
            truncated = True
            continue
        path = (*parent, item.name)
        paths.append(path)
        named = schema.type_named(item.type.named_type)
        if named and named.input_fields:
            if len(path) >= 3 or named.name in seen:
                truncated = True
                continue
            available = max(0, 9 - len(paths) - len(queue))
            truncated |= len(named.input_fields) > available
            queue.extend(
                (child, path, (*seen, named.name)) for child in named.input_fields[:available]
            )
    output = schema.type_named(field.type.named_type)
    nested: list[str] = []
    nested_truncated = False
    for child in output.fields if output else ():
        if child.type.is_list:
            if len(nested) == 4 or _identifier(child.name) is None:
                nested_truncated = True
                break
            nested.append(child.name)
    return AIOperationStructure(
        returns_list=field.type.is_list,
        input_paths=tuple(paths),
        inputs_truncated=truncated or bool(queue),
        nested_list_fields=tuple(nested),
        nested_lists_truncated=nested_truncated,
    )


def serialize_context(context: AIContext) -> str:
    """The single serialization path used for byte limits and the actual Ollama request."""
    value = context.model_dump(mode="json")
    value["security_facts"] = [
        fact.model_dump(mode="json", exclude_none=True) for fact in context.security_facts
    ]
    for operation in value["operations"]:
        if operation["response_observation"] is None:
            del operation["response_observation"]
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )


def build_ai_context(result: SafeExecutionScanResult | ActiveExecutionScanResult) -> AIContext:
    """Read named fields only. No URLs, documents, variables, descriptions, or error text."""
    if not isinstance(result, (SafeExecutionScanResult, ActiveExecutionScanResult)):
        raise ValueError("AI interpretation supports single-context completed scans only.")
    active = result if isinstance(result, ActiveExecutionScanResult) else None
    safe = active.safe_execution if active else result
    assert isinstance(safe, SafeExecutionScanResult)
    analysis = safe.query_generation.operation_analysis
    schema_scan = analysis.schema_scan
    introspection = schema_scan.introspection
    endpoints = {item.endpoint: f"endpoint_{i}" for i, item in enumerate(analysis.endpoints, 1)}
    for item in schema_scan.schemas:
        endpoints.setdefault(item.endpoint, f"endpoint_{len(endpoints) + 1}")
    security_facts, coverage = ordered_security_context(safe, active, endpoints)
    security_facts_total = len(security_facts)
    parsed = {item.endpoint: item.schema for item in schema_scan.schemas}
    operations = list(
        {
            (operation.endpoint, operation.kind, operation.name): operation
            for item in analysis.endpoints
            for operation in item.operations
        }.values()
    )
    queries = {(item.endpoint, item.operation_name): item for item in safe.query_generation.queries}
    executions = {(item.endpoint, item.operation_name): item for item in safe.executions}
    candidates = (
        {
            (item.generated_mutation.endpoint, item.generated_mutation.operation_name): item
            for item in active.preview.candidates
        }
        if active
        else {}
    )
    mutations = (
        {
            (
                item.preview.generated_mutation.endpoint,
                item.preview.generated_mutation.operation_name,
            ): item
            for item in active.executions
        }
        if active
        else {}
    )
    observed = {
        (fact.endpoint, fact.kind, fact.name)
        for fact in security_facts
        if fact.category.value == "finding"
        or fact.evaluation == "violated"
        or (fact.evaluation == "unresolved" and fact.attempts)
    }
    structural = {
        (fact.endpoint, fact.kind, fact.name)
        for fact in security_facts
        if fact.category.value == "review_candidate"
    }

    def evidence_rank(operation: OperationAnalysis) -> tuple[bool, bool, bool, bool, bool, bool]:
        key = (operation.endpoint, operation.name)
        reference = (endpoints[operation.endpoint], operation.kind.value, operation.name)
        event = executions.get(key) if operation.kind is OperationKind.QUERY else mutations.get(key)
        attempted = event is not None and event.attempted
        sensitive = bool(_SECURITY_ROLES.intersection(operation.categories))
        error = (
            attempted and event is not None and event.status is QueryExecutionStatus.GRAPHQL_ERROR
        )
        return (
            reference in observed,
            sensitive and error,
            error,
            reference in structural,
            sensitive,
            attempted,
        )

    # Stable sorting retains Phase 7 order for equal interest, evidence and score.
    operations.sort(
        key=lambda item: (
            PRIORITY_RANK[item.priority],
            tuple(-flag for flag in evidence_rank(item)),
            -item.interest_score,
        )
    )
    eligible = [item for item in operations if _identifier(item.name) is not None]
    selected_operations = eligible[:MAX_AI_OPERATIONS]
    reserved_reference = None
    if len(eligible) > len(selected_operations) and not any(
        op.priority not in {InterestPriority.CRITICAL_INTEREST, InterestPriority.HIGH_INTEREST}
        and any(evidence_rank(op)[:2])
        for op in selected_operations
    ):
        reserve = next(
            (
                item
                for item in eligible[MAX_AI_OPERATIONS:]
                if item.priority
                not in {InterestPriority.CRITICAL_INTEREST, InterestPriority.HIGH_INTEREST}
                and any(evidence_rank(item)[:2])
            ),
            None,
        )
        if reserve is not None:
            selected_operations[-1] = reserve
            reserved_reference = (
                f"{endpoints[reserve.endpoint]}/{reserve.kind.value}/{reserve.name}"
            )
    included: list[AIOperation] = []
    for operation in selected_operations:
        name = _identifier(operation.name)
        if name is None:
            continue
        key = (operation.endpoint, name)
        query = queries.get(key) if operation.kind is OperationKind.QUERY else None
        execution = executions.get(key) if operation.kind is OperationKind.QUERY else None
        candidate = candidates.get(key) if operation.kind is OperationKind.MUTATION else None
        mutation = mutations.get(key) if operation.kind is OperationKind.MUTATION else None
        artifact = candidate.generated_mutation if candidate else query
        response = mutation.response if mutation else execution.response if execution else None
        status = mutation.status if mutation else execution.status if execution else None
        included.append(
            AIOperation(
                operation=f"{endpoints[operation.endpoint]}/{operation.kind.value}/{name}",
                kind=operation.kind,
                name=name,
                return_type=_identifier(operation.return_type.named_type),
                priority=operation.priority,
                interest_score=operation.interest_score,
                categories=operation.categories,
                generated=artifact.success if artifact else False,
                manual_adjustment_required=bool(artifact and artifact.manual_adjustments),
                execution_status=status,
                http_status=response.status_code if response else None,
                attempted=mutation.attempted
                if mutation
                else execution.attempted
                if execution
                else False,
                mutation_safety=candidate.decision if candidate else None,
                selectable=candidate.selectable if candidate else False,
                selected=mutation.selected if mutation else False,
                mutation_decision=mutation.decision if mutation else None,
                schema_structure=_operation_structure(
                    parsed.get(operation.endpoint), operation.kind, name
                ),
                response_observation=_response_observation(status, response.body)
                if response
                else None,
            )
        )
    schemas = []
    for item in schema_scan.schemas:
        summary = item.summary
        if summary and item.endpoint in endpoints:
            schemas.append(
                AISchemaSummary(
                    endpoint=endpoints[item.endpoint],
                    query_root=_identifier(summary.query_root),
                    mutation_root=_identifier(summary.mutation_root),
                    total_types=summary.total_type_count,
                    queries=summary.query_field_count,
                    mutations=summary.mutation_field_count,
                    subscriptions=summary.subscription_field_count,
                    schema_retrieval="partial"
                    if item.schema_retrieval_status.value == "partial"
                    else "retrieved",
                )
            )
    schemas_total = len(schemas)
    # Only aggregate numeric facts; never copy error/reason strings into the prompt.
    counts = {
        "schema_parsing_failures": sum(not item.success for item in schema_scan.schemas),
        "introspection_unavailable": sum(
            item.minimal_result.status.value != "enabled" for item in introspection.introspections
        ),
        "query_generation_failures": sum(
            not item.success for item in safe.query_generation.queries
        ),
        "query_requests": sum(
            item.evidence_type is EvidenceType.QUERY_EXECUTION for item in result.evidence
        ),
        "mutation_requests": sum(
            item.evidence_type is EvidenceType.MUTATION_EXECUTION for item in result.evidence
        ),
        "query_count": sum(item.queries for item in schemas),
        "mutation_count": sum(item.mutations for item in schemas),
        "mutation_not_attempted": sum(not item.attempted for item in active.executions)
        if active
        else 0,
    }
    # Count the complete results before truncation. HTTP 200 and an attempted request
    # are not success classifications; skipped operations never enter success totals.
    for status in QueryExecutionStatus:
        counts[f"query_{status.value}"] = sum(item.status is status for item in safe.executions)
        counts[f"mutation_{status.value}"] = (
            sum(item.attempted and item.status is status for item in active.executions)
            if active
            else 0
        )
    schemas = schemas[:10]
    counts.update(
        {
            "deterministic_findings": sum(f.category.value == "finding" for f in security_facts),
            "policy_violations": sum(f.evaluation == "violated" for f in security_facts),
            "policy_satisfied": sum(f.evaluation == "satisfied" for f in security_facts),
            "policy_unresolved": sum(f.evaluation == "unresolved" for f in security_facts),
            "security_observations": sum(
                f.category.value == "security_observation" for f in security_facts
            ),
        }
    )
    while True:
        context = AIContext(
            mode=introspection.detection.discovery.mode,
            final_batch_confirmed=active.confirmed if active else None,
            metadata=AIContextMetadata(
                operations_total=len(operations),
                operations_included=len(included),
                operations_omitted=len(operations) - len(included),
                schemas_total=schemas_total,
                schemas_included=len(schemas),
                security_facts_total=security_facts_total,
                security_facts_included=len(security_facts),
                security_facts_omitted=security_facts_total - len(security_facts),
                deterministic_findings=counts["deterministic_findings"],
                policy_violations=counts["policy_violations"],
                policy_satisfied=counts["policy_satisfied"],
                policy_unresolved=counts["policy_unresolved"],
                context_truncated=(
                    len(included) < len(operations)
                    or len(schemas) < schemas_total
                    or len(security_facts) < security_facts_total
                ),
            ),
            operations=tuple(included),
            schemas=tuple(schemas),
            counts=counts,
            security_facts=tuple(security_facts),
            capability_coverage=coverage,
        )
        # Include the byte-count field itself: converge on its exact serialized digit width.
        while context.metadata.serialized_bytes != len(serialize_context(context).encode("utf-8")):
            size = len(serialize_context(context).encode("utf-8"))
            context = context.model_copy(
                update={"metadata": context.metadata.model_copy(update={"serialized_bytes": size})}
            )
        if len(serialize_context(context).encode("utf-8")) <= MAX_CONTEXT_BYTES:
            return context
        # Security facts have reserved capacity ahead of every ordinary operation.
        if included:
            included.pop(
                -2 if len(included) > 2 and included[-1].operation == reserved_reference else -1
            )
        elif schemas:
            schemas.pop()
        elif security_facts:
            security_facts.pop()
        else:
            raise ValueError("AI summary exceeds the bounded context size.")
