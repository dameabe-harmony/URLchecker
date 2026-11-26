"""Scores the pipeline against labelled cases: catch rate (recall) and how often warnings are right (precision).

Each case directory holds code with planted bugs (or a clean control), an expected.json
listing what should be reported, and optionally hypotheses.json for the proof step.
A reported finding matches an expected one on rule, file and line (±1).
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .context import build_context
from .hypotheses import loader
from .pipeline import run
from .report import rank

BENCH_FILES = ["expected.json", "hypotheses.json"]


def score_case(case_dir: Path, offline: bool = False, registry=None) -> dict:
    expected = json.loads((case_dir / "expected.json").read_text())["expected"]
    hyps = loader.load(case_dir / "hypotheses.json") if (case_dir / "hypotheses.json").exists() else []
    ctx = build_context(case_dir, exclude=BENCH_FILES)
    reported = rank(run(ctx, offline=offline, registry=registry, hypotheses=hyps).findings)
    # Low-severity hygiene notes (unpinned / undeclared deps) are not scored as bugs.
    reported = [f for f in reported if not f.rule_id.startswith(("DEP003", "DEP005"))]

    matched_exp, matched_rep = set(), set()
    for i, e in enumerate(expected):
        for j, f in enumerate(reported):
            if j in matched_rep:
                continue
            if f.rule_id == e["rule"] and f.file == e["file"] and abs(f.line - e["line"]) <= 1:
                matched_exp.add(i)
                matched_rep.add(j)
                break
    return {
        "case": case_dir.name,
        "tp": [expected[i] for i in sorted(matched_exp)],
        "fn": [e for i, e in enumerate(expected) if i not in matched_exp],
        "fp": [{"rule": f.rule_id, "file": f.file, "line": f.line, "message": f.message}
               for j, f in enumerate(reported) if j not in matched_rep],
    }


def score_all(cases_dir: str | Path, offline: bool = False, registry=None) -> dict:
    results = [score_case(d, offline, registry) for d in sorted(Path(cases_dir).iterdir()) if (d / "expected.json").exists()]
    per_family: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for r in results:
        for kind in ("tp", "fp", "fn"):
            for item in r[kind]:
                family = item["rule"].split(":")[0].rstrip("0123456789") or item["rule"]
                per_family[family][kind] += 1
    tp = sum(len(r["tp"]) for r in results)
    fp = sum(len(r["fp"]) for r in results)
    fn = sum(len(r["fn"]) for r in results)
    return {
        "cases": results,
        "per_family": dict(per_family),
        "tp": tp, "fp": fp, "fn": fn,
        "recall": tp / (tp + fn) if tp + fn else 1.0,
        "precision": tp / (tp + fp) if tp + fp else 1.0,
    }


def run_bench(cases_dir: str, offline: bool = False) -> int:
    s = score_all(cases_dir, offline)
    print(f"{'case':<22} {'caught':>6} {'missed':>6} {'false alarms':>12}")
    for r in s["cases"]:
        print(f"{r['case']:<22} {len(r['tp']):>6} {len(r['fn']):>6} {len(r['fp']):>12}")
        for item in r["fn"]:
            print(f"   missed: {item['rule']} {item['file']}:{item['line']}")
        for item in r["fp"]:
            print(f"   false alarm: {item['rule']} {item['file']}:{item['line']} {item['message']}")
    print(f"\nCatch rate (recall): {s['recall']:.0%}   Warnings that were right (precision): {s['precision']:.0%}"
          f"   ({s['tp']} caught, {s['fn']} missed, {s['fp']} false alarms)")
    print("Note: these cases were written alongside the checks. Treat this as a regression test, not a market claim.")
    return 0 if s["fn"] == 0 and s["fp"] == 0 else 1
