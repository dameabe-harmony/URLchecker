"""Core data types shared by every layer of the pipeline."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(int, Enum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name.lower()


class Status(str, Enum):
    """How much evidence backs a finding. Only PROVEN and STATIC are reported by default."""

    PROVEN = "proven"          # demonstrated: a failing test ran, or a registry lookup returned 404
    STATIC = "static"          # matched a precise rule-based check (no guesswork)
    UNVERIFIED = "unverified"  # a hypothesis we could not prove; hidden unless asked for
    REFUTED = "refuted"        # a hypothesis whose proof test passed: the suspected bug is not there


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: Severity
    status: Status
    file: str
    line: int
    message: str
    evidence: str = ""
    fix_hint: str = ""
    source: str = "rules"  # which layer produced it

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name.lower()
        d["status"] = self.status.value
        return d


@dataclass
class Hypothesis:
    """A suspected bug plus a pytest test that fails if (and only if) the bug is real."""

    id: str
    file: str
    line: int
    category: str
    severity: Severity
    claim: str
    test_code: str
    source: str = "llm"
    meta: dict = field(default_factory=dict)
