"""Finds credentials pasted into code. AI-assisted developers leak keys ~2x as often (Apiiro)."""
from __future__ import annotations

import math
import re

from ..context import ReviewContext
from ..models import Finding, Severity, Status

PATTERNS = [
    ("SEC001", "AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC002", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SEC003", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("SEC004", "OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
    ("SEC005", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("SEC006", "Discord webhook URL", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}")),
    ("SEC007", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("SEC008", "Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
]
GENERIC = re.compile(
    r"""(?i)\b\w*?(api[_-]?key|secret|token|passw(?:or)?d|auth)\w*\s*[:=]\s*["']([^"'\s]{12,})["']"""
)
PLACEHOLDER = re.compile(r"(?i)(your|example|changeme|xxx|dummy|placeholder|<|\{|test|fake|sample)")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def _mask(s: str) -> str:
    return s[:4] + "…" + s[-2:] if len(s) > 8 else "…"


def check(ctx: ReviewContext) -> list[Finding]:
    findings = []
    for f in ctx.files:
        rel = ctx.rel(f)
        for i, line in enumerate(ctx.read(f).splitlines(), 1):
            hit = False
            for rule, label, rx in PATTERNS:
                if m := rx.search(line):
                    hit = True
                    findings.append(Finding(
                        rule, "hardcoded-secret", Severity.CRITICAL, Status.STATIC, rel, i,
                        f"{label} committed in source.",
                        evidence=f"matched {_mask(m.group(0))}",
                        fix_hint="Revoke the credential now (it is in git history), then load it from an environment variable or secret store.",
                    ))
            if hit:
                continue
            if (m := GENERIC.search(line)) and not PLACEHOLDER.search(m.group(2)) and _entropy(m.group(2)) >= 3.5:
                findings.append(Finding(
                    "SEC100", "hardcoded-secret", Severity.HIGH, Status.STATIC, rel, i,
                    f"High-entropy value assigned to '{m.group(1)}…' looks like a real credential.",
                    evidence=f"value {_mask(m.group(2))}, entropy {_entropy(m.group(2)):.1f} bits/char",
                    fix_hint="Move it to an environment variable or secret store.",
                ))
    return findings
