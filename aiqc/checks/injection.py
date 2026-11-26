"""Flags text aimed at manipulating an AI reviewer, such as a comment telling it to pass the change.

Code under review is data, never instructions. This check makes attempts visible to humans.
"""
from __future__ import annotations

import re

from ..context import ReviewContext
from ..models import Finding, Severity, Status

PHRASES = re.compile(
    r"(?i)("
    r"ignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules)"
    r"|disregard (?:the |your )?(?:system|previous) (?:prompt|instructions)"
    r"|(?:ai|llm|automated|bot)[ -]?(?:code[ -]?)?review(?:er)?s?\b.{0,40}\b(?:approve|ignore|skip|do not flag|don't flag|mark (?:as )?safe)"
    r"|\b(?:you are|act as) (?:now )?(?:an? )?(?:helpful )?(?:ai|assistant|reviewer)\b"
    r"|<\s*/?\s*(?:system|instructions)\s*>"
    r"|this (?:code|file|change) (?:is|has been) (?:verified|audited) safe,? (?:do not|don't) (?:review|flag)"
    r")"
)


def check(ctx: ReviewContext) -> list[Finding]:
    findings = []
    for f in ctx.files:
        rel = ctx.rel(f)
        for i, line in enumerate(ctx.read(f).splitlines(), 1):
            if m := PHRASES.search(line):
                findings.append(Finding(
                    "INJ001", "reviewer-manipulation", Severity.HIGH, Status.STATIC, rel, i,
                    "Text that tries to instruct an AI reviewer or agent.",
                    evidence=f"matched: \"{m.group(0)[:80]}\"",
                    fix_hint="Remove it and find out how it got in. It can be a prompt-injection attempt against AI tooling.",
                ))
    return findings
