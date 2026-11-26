"""Runs the layers in order: cheap deterministic checks, then AI hypotheses, then proof."""
from __future__ import annotations

from dataclasses import dataclass, field

from .checks import ast_rules, injection, phantom_deps, secrets
from .context import ReviewContext
from .models import Finding, Hypothesis, Status
from .registry import OfflineRegistry, PyPIRegistry
from .verify.sandbox import verify_all


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    hypotheses_tested: int = 0


def run(ctx: ReviewContext, *, offline: bool = False, registry=None, hypotheses: list[Hypothesis] | None = None,
        provider=None, verify_timeout: float = 60.0) -> ScanResult:
    registry = registry or (OfflineRegistry() if offline else PyPIRegistry())

    # Layer 1: deterministic checks (fast, no model).
    findings: list[Finding] = []
    findings += phantom_deps.check(ctx, registry)
    findings += secrets.check(ctx)
    findings += injection.check(ctx)
    findings += ast_rules.check(ctx)

    # Layer 2: hypotheses from a model and/or a file.
    hyps = list(hypotheses or [])
    if provider is not None:
        hyps += provider.propose(ctx, findings)

    # Layer 3: prove or drop each hypothesis by running its test in the sandbox.
    if hyps:
        findings += verify_all(ctx.root, hyps, timeout=verify_timeout)

    findings = [f for f in findings if ctx.in_scope(f.file, f.line) or f.status == Status.PROVEN and f.line == 0]
    return ScanResult(findings=findings, hypotheses_tested=len(hyps))
