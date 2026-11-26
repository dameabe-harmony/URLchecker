"""Command line: `python -m aiqc scan|guard|bench`."""
from __future__ import annotations

import argparse
import sys

from . import guard, report
from .context import build_context
from .hypotheses import loader
from .models import Severity, Status
from .pipeline import run


def _scan(args) -> int:
    ctx = build_context(args.path, diff_base=args.diff, exclude=args.exclude)
    hyps = []
    for h in args.hypotheses or []:
        hyps += loader.load(h)
    provider = None
    if args.llm:
        from .hypotheses.llm import ClaudeHypothesisProvider
        provider = ClaudeHypothesisProvider(model=args.model)
    result = run(ctx, offline=args.offline, hypotheses=hyps, provider=provider, verify_timeout=args.timeout)
    min_sev = Severity[args.min_severity.upper()]
    shown = report.rank(result.findings, show_unverified=args.show_unverified, min_severity=min_sev)
    hidden = 0 if args.show_unverified else sum(
        f.status in (Status.UNVERIFIED, Status.REFUTED) for f in result.findings)
    if args.format == "json":
        print(report.render_json(shown, hidden))
    elif args.format == "markdown":
        print(report.render_markdown(shown, args.max_comments, hidden))
    else:
        print(report.render_text(shown, args.max_comments, hidden))
    fail_at = Severity[args.fail_on.upper()] if args.fail_on != "never" else None
    return 1 if fail_at is not None and any(f.severity >= fail_at for f in shown) else 0


def _bench(args) -> int:
    from .bench import run_bench
    return run_bench(args.cases, offline=args.offline)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="aiqc", description="Quality control for AI-written code.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="review a file or project")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--diff", metavar="BASE", help="only report on lines changed since this git ref")
    s.add_argument("--exclude", action="append", default=[], help="glob to skip (repeatable); .aiqcignore is also read")
    s.add_argument("--hypotheses", action="append", metavar="FILE", help="JSON file of hypotheses with proof tests")
    s.add_argument("--llm", action="store_true", help="ask Claude for hypotheses (needs Anthropic credentials)")
    s.add_argument("--model", default="claude-opus-5-5")
    s.add_argument("--offline", action="store_true", help="skip registry lookups")
    s.add_argument("--show-unverified", action="store_true", help="also show hypotheses that were not proven")
    s.add_argument("--max-comments", type=int, default=10)
    s.add_argument("--min-severity", default="low", choices=["info", "low", "medium", "high", "critical"])
    s.add_argument("--format", default="text", choices=["text", "markdown", "json"])
    s.add_argument("--fail-on", default="high", choices=["never", "low", "medium", "high", "critical"],
                   help="exit 1 if a shown finding is at least this severe (for CI)")
    s.add_argument("--timeout", type=float, default=60.0, help="seconds per proof test")
    s.set_defaults(func=_scan)

    g = sub.add_parser("guard", help="PreToolUse hook: block destructive agent commands")
    g.set_defaults(func=lambda a: guard.main())

    b = sub.add_parser("bench", help="score the checks against labelled cases")
    b.add_argument("--cases", default="bench/cases")
    b.add_argument("--offline", action="store_true")
    b.set_defaults(func=_bench)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
