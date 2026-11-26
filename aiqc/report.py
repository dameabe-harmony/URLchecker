"""Ranks findings, removes duplicates, caps the comment count, and renders output."""
from __future__ import annotations

import json

from .models import Finding, Severity, Status

STATUS_RANK = {Status.PROVEN: 0, Status.STATIC: 1, Status.UNVERIFIED: 2, Status.REFUTED: 3}
ICON = {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡", Severity.LOW: "🔵", Severity.INFO: "⚪"}


def rank(findings: list[Finding], show_unverified: bool = False, min_severity: Severity = Severity.LOW) -> list[Finding]:
    keep = [
        f for f in findings
        if f.severity >= min_severity and (show_unverified or f.status in (Status.PROVEN, Status.STATIC))
    ]
    seen, unique = set(), []
    for f in sorted(keep, key=lambda f: (-f.severity, STATUS_RANK[f.status], f.file, f.line)):
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def summary_counts(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.severity.name.lower()] = out.get(f.severity.name.lower(), 0) + 1
    return out


def render_text(findings: list[Finding], max_comments: int, hidden: int = 0) -> str:
    if not findings:
        lines = ["aiqc: no findings."]
    else:
        lines = [f"aiqc: {len(findings)} finding(s) " + json.dumps(summary_counts(findings))]
        for f in findings[:max_comments]:
            lines.append(f"\n{ICON[f.severity]} [{f.severity.name}] {f.file}:{f.line}  {f.rule_id} ({f.category}, {f.status.value})")
            lines.append(f"   {f.message}")
            if f.evidence:
                lines.append(f"   evidence: {f.evidence}")
            if f.fix_hint:
                lines.append(f"   fix: {f.fix_hint}")
        if len(findings) > max_comments:
            lines.append(f"\n… {len(findings) - max_comments} lower-ranked finding(s) not shown (raise --max-comments).")
    if hidden:
        lines.append(f"({hidden} hypothesis(es) hidden: refuted by their test or not proven. Use --show-unverified to see them.)")
    return "\n".join(lines)


def render_markdown(findings: list[Finding], max_comments: int, hidden: int = 0) -> str:
    if not findings:
        return "### aiqc review\nNo findings."
    rows = ["### aiqc review", "", "| | Where | Issue | Evidence |", "|---|---|---|---|"]
    for f in findings[:max_comments]:
        ev = f.evidence.replace("|", "\\|").replace("\n", " ")[:120]
        rows.append(f"| {ICON[f.severity]} {f.severity.name.title()} | `{f.file}:{f.line}` | **{f.rule_id}** {f.message} | {f.status.value}: {ev} |")
    if len(findings) > max_comments:
        rows.append(f"\n_{len(findings) - max_comments} lower-ranked finding(s) omitted._")
    if hidden:
        rows.append(f"\n_{hidden} hypothesis(es) hidden (refuted or not proven)._")
    return "\n".join(rows)


def render_json(findings: list[Finding], hidden: int = 0) -> str:
    return json.dumps({"findings": [f.to_dict() for f in findings], "suppressed_unverified": hidden}, indent=2)
