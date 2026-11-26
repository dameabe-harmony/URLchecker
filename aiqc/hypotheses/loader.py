"""Loads hypotheses written by hand (or by another tool) from a JSON file."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Hypothesis, Severity


def from_dict(d: dict, source: str) -> Hypothesis:
    return Hypothesis(
        id=d["id"], file=d["file"], line=int(d.get("line", 0)), category=d.get("category", "logic"),
        severity=Severity[d.get("severity", "medium").upper()], claim=d["claim"], test_code=d["test_code"],
        source=source, meta={"fix_hint": d.get("fix_hint", "")},
    )


def load(path: str | Path) -> list[Hypothesis]:
    data = json.loads(Path(path).read_text())
    return [from_dict(d, source=f"file:{Path(path).name}") for d in data]
