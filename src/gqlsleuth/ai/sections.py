"""Shared interpretation presentation and application-owned reference metadata."""

import re
from collections import Counter
from dataclasses import dataclass

from gqlsleuth.ai.models import AIInterpretationResult
from gqlsleuth.presentation.terminology import category_label

QUALITY_WARNING_DESCRIPTIONS = {
    "unsupported_security_assurance": (
        "The interpretation may offer unsupported overall security assurance."
    ),
    "false_absence_claim": (
        "An absence claim may contradict supplied Findings or security-relevant observations."
    ),
    "unsupported_outcome_inference": (
        "An execution outcome may be used to infer an unsupported cause or security conclusion."
    ),
    "unsupported_control_claim": (
        "A claim that a security control is present, effective or absent "
        "may lack supporting evidence."
    ),
    "unsupported_review_conclusion": (
        "A review conclusion may exceed what the supplied facts and schema coverage support."
    ),
    "unsupported_execution_claim": (
        "An execution claim may conflict with supplied execution counts or outcomes."
    ),
    "incomplete_security_summary": "The interpretive summary may be incomplete or cut off.",
    "incomplete_prose": "Other interpretation text may be incomplete or cut off.",
}


def quality_warning_description(code: str) -> str:
    """Human wording only; retain unknown warnings without interpreting their identifiers."""
    return QUALITY_WARNING_DESCRIPTIONS.get(
        code, "Unrecognized AI quality warning; consult canonical JSON for its identifier."
    )


def withholding_diagnostic_rows(
    result: AIInterpretationResult,
) -> tuple[tuple[str, str, str, str], ...]:
    """Resolve recorded field identities only; never inspect or replay rejected prose."""
    interpretation = result.interpretation
    if interpretation is None:
        return ()
    rows = []
    for decision in dict.fromkeys(result.withheld_fields or ()):
        references: tuple[str, ...] | None = None
        if decision.section == "operation_interpretations":
            operations = interpretation.operation_interpretations
            if 0 <= decision.index < len(operations):
                references = (operations[decision.index].operation,)
        else:
            entries = (
                (interpretation.summary_interpretation,)
                if decision.section == "summary_interpretation"
                else interpretation.review_insights
                if decision.section == "review_insights"
                else interpretation.limitations
            )
            if 0 <= decision.index < len(entries):
                entry = entries[decision.index]
                references = (*entry.operations, *entry.security_facts)
        codes = tuple(code for code in decision.rule_codes if code in QUALITY_WARNING_DESCRIPTIONS)
        rows.append(
            (
                f"{decision.section}[{decision.index}]",
                ", ".join(references)
                if references
                else "Context-wide"
                if references is not None
                else "Reference unavailable",
                decision.field,
                ", ".join(codes) or "Validation category unavailable",
            )
        )
    return tuple(rows)


def quality_summary_lines(
    result: AIInterpretationResult, *, compact: bool = False
) -> tuple[str, ...]:
    """Count recorded field decisions, never model wording or rendered output.

    These presentation-only counters do not change the canonical result schema. A field
    with several warning categories is counted once; two fields may affect one operation.
    """
    if result.interpretation is None:
        return ()
    total = len(result.interpretation.operation_interpretations)
    if result.withheld_fields is None:
        return (
            (f"Operation interpretations: {total} supplied; withholding accounting unavailable.",)
            if compact
            else ()
        )
    withheld = set(result.withheld_fields)
    operations = {item.index for item in withheld if item.section == "operation_interpretations"}
    interpretation_count = sum(
        item.section == "operation_interpretations" and item.field == "interpretation"
        for item in withheld
    )
    follow_up_count = sum(
        item.section == "operation_interpretations" and item.field == "manual_follow_up"
        for item in withheld
    )
    warning_count = len(set(result.quality_warnings))
    category = "category" if warning_count == 1 else "categories"
    summary_count = sum(item.section == "summary_interpretation" for item in withheld)
    theme_count = sum(item.section == "review_insights" for item in withheld)
    limitation_count = sum(item.section == "limitations" for item in withheld)
    if compact:
        return (
            f"Operation interpretations: {total - interpretation_count}/{total} retained; "
            f"{interpretation_count} withheld."
            if total
            else "No operation interpretations supplied.",
            f"Quality: {warning_count} warning {category}; {len(withheld)} "
            f"{'field' if len(withheld) == 1 else 'fields'} withheld."
            if warning_count or withheld
            else "Quality: no withholding recorded.",
        )
    return (
        f"AI quality: {warning_count} warning {category}; {len(withheld)} text "
        f"{'field' if len(withheld) == 1 else 'fields'} withheld.",
        f"Operation interpretations: {total - interpretation_count} retained / {total} supplied; "
        f"{interpretation_count} withheld; {len(operations)} "
        f"{'operation' if len(operations) == 1 else 'operations'} affected.",
        f"Other withheld fields: {follow_up_count} operation "
        f"{'follow-up' if follow_up_count == 1 else 'follow-ups'}; "
        f"{summary_count} summary; {theme_count} cross-operation; {limitation_count} "
        f"{'limitation' if limitation_count == 1 else 'limitations'}.",
    )


def operation_metadata(
    result: AIInterpretationResult, reference: str
) -> tuple[tuple[str, str], ...]:
    operation = next((o for o in result.references.operations if o.operation == reference), None)
    if operation is None:
        return (("Metadata", "Reference projection unavailable"),)
    return (
        ("Review interest", operation.priority.value.upper().replace("_", " ")),
        *(
            (("Categories", ", ".join(category_label(c.value) for c in operation.categories)),)
            if operation.categories
            else ()
        ),
    ) + (
        (
            "Execution",
            (
                operation.execution_status.value
                if operation.execution_status
                else operation.mutation_decision.value
                if operation.mutation_decision
                else "not_attempted"
            ).upper(),
        ),
    )


def usage_rows(result: AIInterpretationResult) -> tuple[tuple[str, str], ...]:
    usage = result.usage
    if usage is None:
        return (("Attempts", str(result.attempt_count)),)

    def value(count: int | None) -> str:
        return f"{count:,}" if count is not None else "Not reported"

    rows: tuple[tuple[str, str], ...] = (
        ("Attempts", str(result.attempt_count)),
        ("Prompt tokens (session total)", value(usage.total_prompt_tokens)),
        ("Completion tokens (session total)", value(usage.total_completion_tokens)),
        ("Output limit hits", str(usage.output_limit_hit_count)),
        (
            "Provider done reasons",
            "; ".join(f"{key}: {count}" for key, count in usage.done_reason_counts),
        ),
    )
    if usage.accepted_attempt is not None:
        final = result.attempts[usage.accepted_attempt - 1].usage
        rows += (
            (
                "Accepted completion tokens / limit",
                f"{value(final.completion_tokens)} / {value(final.completion_token_limit)}",
            ),
            ("Completion tokens remaining", value(final.completion_tokens_remaining)),
            ("Configured context token limit", value(final.context_token_limit)),
            ("Approx. context tokens remaining", value(final.approx_context_tokens_remaining)),
        )
    return rows


def operation_label(result: AIInterpretationResult, reference: str) -> str:
    """Resolve a supplied identity; opaque endpoint labels disambiguate multiple surfaces."""
    operation = next((o for o in result.references.operations if o.operation == reference), None)
    if operation is None:
        return reference
    label = f"{operation.kind.value.title()}: {operation.name}"
    endpoints = {o.operation.split("/", 1)[0] for o in result.references.operations}
    if len(endpoints) > 1:
        label += f" (Endpoint {reference.split('/', 1)[0].removeprefix('endpoint_')})"
    return label


_PROSE_REFERENCE = re.compile(r"(?<![\w/])endpoint_\d+/(?:query|mutation)/[_A-Za-z]\w*(?![\w/])")
_PROSE_FACT_REFERENCE = re.compile(r"(?<![\w/])SF[1-9]\d*(?![\w/])")
_TERMINAL_CONTROLS = dict.fromkeys((*range(0, 9), *range(11, 32), *range(127, 160)))


def visible_ai_prose(
    result: AIInterpretationResult, section: str, index: int, field: str, text: str
) -> str:
    """Resolve known references for display and honor omissions recorded by older results."""
    if not text.strip() or any(
        (item.section, item.index, item.field) == (section, index, field)
        for item in result.withheld_fields or ()
    ):
        return ""
    text = text.translate(_TERMINAL_CONTROLS)
    if not (_PROSE_REFERENCE.search(text) or _PROSE_FACT_REFERENCE.search(text)):
        return text
    names = {item.operation: item.name for item in result.references.operations}
    name_counts = Counter(names.values())
    for reference in dict.fromkeys(match[0] for match in _PROSE_REFERENCE.finditer(text)):
        if reference not in names:
            continue
        endpoint, _, _ = reference.split("/")
        name = names[reference]
        if name_counts[name] == 1:
            text = re.sub(
                rf"(?<!\w)({re.escape(name)}(?:\s+(?:query|mutation))?)\s+"
                rf"\([`']?{re.escape(reference)}[`']?\)",
                r"\1",
                text,
            )
        else:
            names[reference] = f"{name} (Endpoint {endpoint.removeprefix('endpoint_')})"
    facts = result.references.security_facts
    endpoints = {reference.split("/", 1)[0] for reference in names}
    endpoints.update(fact.endpoint for fact in facts if fact.endpoint)
    fact_labels: dict[str, str] = {}
    for fact in facts:
        if fact.security_fact_ref in name_counts:
            continue
        subject = category_label((fact.candidate_type or fact.capability).value).lower()
        label = (
            f"the {subject.removesuffix(' review')} review"
            if fact.candidate_type
            else f"the {subject} record"
        )
        if fact.name:
            field_path = ".".join(fact.path) or fact.argument
            label += f" for {fact.name}" + (f" ({field_path})" if field_path else "")
        if fact.endpoint and len(endpoints) > 1:
            label += f" on Endpoint {fact.endpoint.removeprefix('endpoint_')}"
        fact_labels[fact.security_fact_ref] = label
    text = _PROSE_FACT_REFERENCE.sub(lambda match: fact_labels.get(match[0], match[0]), text)
    return _PROSE_REFERENCE.sub(lambda match: names.get(match[0], match[0]), text)


@dataclass(frozen=True)
class AIProseBlock:
    """Human-only prose layout shared by the console and report projections."""

    title: str = ""
    details: tuple[tuple[str, str], ...] = ()
    paragraphs: tuple[str, ...] = ()
    references: tuple[str, ...] = ()


def interpretation_sections(
    result: AIInterpretationResult,
) -> tuple[tuple[str, tuple[AIProseBlock, ...]], ...]:
    interpretation = result.interpretation
    if interpretation is None:
        return ()
    summary = interpretation.summary_interpretation
    sections: list[tuple[str, list[AIProseBlock]]] = [
        ("Interpretive Summary", []),
        ("Operation Analysis", []),
        ("Cross-Operation Review Themes", []),
        ("Limitations", []),
    ]
    if text := visible_ai_prose(result, "summary_interpretation", 0, "text", summary.text):
        sections[0][1].append(
            AIProseBlock(
                paragraphs=(text,), references=(*summary.operations, *summary.security_facts)
            )
        )
    for index, item in enumerate(interpretation.operation_interpretations):
        paragraphs = tuple(
            prefix + text
            for prefix, field, value in (
                ("Interpretation: ", "interpretation", item.interpretation),
                ("Manual follow-up: ", "manual_follow_up", item.manual_follow_up),
            )
            if (text := visible_ai_prose(result, "operation_interpretations", index, field, value))
        )
        if paragraphs:
            sections[1][1].append(
                AIProseBlock(
                    title=operation_label(result, item.operation),
                    details=operation_metadata(result, item.operation),
                    paragraphs=paragraphs,
                    references=(item.operation,),
                )
            )
    for index, insight in enumerate(interpretation.review_insights):
        paragraphs = tuple(
            prefix + text
            for prefix, field, value in (
                ("", "interpretation", insight.interpretation),
                ("Manual follow-up: ", "manual_follow_up", insight.manual_follow_up),
            )
            if (text := visible_ai_prose(result, "review_insights", index, field, value))
        )
        if paragraphs:
            sections[2][1].append(
                AIProseBlock(
                    title="; ".join(operation_label(result, ref) for ref in insight.operations)
                    or "Security-fact review",
                    paragraphs=paragraphs,
                    references=(*insight.operations, *insight.security_facts),
                )
            )
    for index, limitation in enumerate(interpretation.limitations):
        if text := visible_ai_prose(result, "limitations", index, "text", limitation.text):
            sections[3][1].append(
                AIProseBlock(
                    paragraphs=(text,),
                    references=(*limitation.operations, *limitation.security_facts),
                )
            )
    return tuple((title, tuple(blocks)) for title, blocks in sections)
