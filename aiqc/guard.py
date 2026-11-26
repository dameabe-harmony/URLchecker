"""Checks an AI agent's actions before they run (a Claude Code PreToolUse hook).

Catches the failure behind the Replit incident: an agent running a destructive command
nobody reviewed. Also refuses `pip install` of packages that do not exist on PyPI.

Install in .claude/settings.json:
  {"hooks": {"PreToolUse": [{"matcher": "Bash",
    "hooks": [{"type": "command", "command": "python -m aiqc guard"}]}]}}
"""
from __future__ import annotations

import json
import re
import shlex
import sys

from .registry import PyPIRegistry

DENY = [
    (r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\w*\s+(/|~|\*|\$HOME|\.\s*$|/\*)", "recursive force-delete of a root, home or whole directory"),
    (r"(?i)\bdrop\s+(table|database|schema)\b", "drops a database object"),
    (r"(?i)\btruncate\s+table\b", "empties a table"),
    (r"(?i)\bdelete\s+from\s+\w+\s*(;|$|\"|')", "DELETE without a WHERE clause"),
    (r"\bgit\s+push\b.*(--force\b|-f\b)(?!-with-lease)", "force-push rewrites shared history"),
    (r"\bgit\s+reset\s+--hard\b", "discards uncommitted work"),
    (r"\bgit\s+clean\s+-[a-zA-Z]*f", "deletes untracked files"),
    (r"\bterraform\s+destroy\b", "destroys infrastructure"),
    (r"\bkubectl\s+delete\b", "deletes cluster resources"),
    (r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b", "pipes a downloaded script straight into a shell"),
    (r"\bchmod\s+-R\s+777\b", "makes everything world-writable"),
    (r"\bmkfs(\.\w+)?\b|\bdd\s+if=.*\bof=/dev/", "overwrites a disk"),
]
PIP_INSTALL = re.compile(r"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip)\s+install\s+(.+)")


def _pip_packages(command: str) -> list[str]:
    pkgs = []
    for m in PIP_INSTALL.finditer(command):
        try:
            tokens = shlex.split(m.group(1).split("&&")[0].split(";")[0])
        except ValueError:
            continue
        skip_next = False
        for t in tokens:
            if skip_next:
                skip_next = False
                continue
            if t in {"-r", "-c", "-e", "--index-url", "-i", "--extra-index-url", "-t", "--target"}:
                skip_next = True
                continue
            if t.startswith("-") or "/" in t or t.startswith("."):
                continue
            name = re.split(r"[=<>!~\[;@ ]", t, maxsplit=1)[0]
            if name:
                pkgs.append(name)
    return pkgs


def evaluate(tool_name: str, tool_input: dict, registry=None) -> tuple[str, str]:
    """Returns (decision, reason) where decision is 'allow' or 'deny'."""
    if tool_name != "Bash":
        return "allow", ""
    command = tool_input.get("command", "")
    for pattern, why in DENY:
        if re.search(pattern, command):
            return "deny", f"aiqc guard blocked this command: it {why}. Ask the user to run it themselves if it is intended."
    registry = registry or PyPIRegistry()
    for pkg in _pip_packages(command):
        info = registry.lookup(pkg)
        if not info.exists:
            return "deny", f"aiqc guard: '{pkg}' does not exist on PyPI (likely a made-up name; installing it later could pull malware)."
    return "allow", ""


def main(stdin=sys.stdin, stdout=sys.stdout, registry=None) -> int:
    try:
        event = json.load(stdin)
    except json.JSONDecodeError:
        return 0  # never block on malformed input; fail open with no output
    decision, reason = evaluate(event.get("tool_name", ""), event.get("tool_input") or {}, registry)
    if decision == "deny":
        json.dump({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }}, stdout)
    return 0
