"""Collects the files to review, and (in diff mode) which lines changed."""
from __future__ import annotations

import re
import subprocess
from fnmatch import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", "build", "dist"}
TEXT_SUFFIXES = {".py", ".txt", ".toml", ".cfg", ".ini", ".env", ".yaml", ".yml", ".json", ".md", ".sh", ".js", ".ts"}


@dataclass
class ReviewContext:
    root: Path
    files: list[Path]
    changed_lines: dict[str, set[int]] | None = None  # None = review everything
    sources: dict[str, str] = field(default_factory=dict)

    def rel(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()

    def read(self, path: Path) -> str:
        key = self.rel(path)
        if key not in self.sources:
            try:
                self.sources[key] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self.sources[key] = ""
        return self.sources[key]

    def python_files(self) -> list[Path]:
        return [f for f in self.files if f.suffix == ".py"]

    def in_scope(self, rel_file: str, line: int) -> bool:
        if self.changed_lines is None:
            return True
        lines = self.changed_lines.get(rel_file)
        if lines is None:
            return False
        return line == 0 or line in lines


def _ignore_patterns(root: Path) -> list[str]:
    f = root / ".aiqcignore"
    if not f.is_file():
        return []
    return [ln.strip().rstrip("/") for ln in f.read_text().splitlines() if ln.strip() and not ln.startswith("#")]


def _ignored(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch(rel, p) or rel == p or rel.startswith(p + "/") for p in patterns)


def _walk(root: Path, extra_ignores: list[str] | None = None) -> list[Path]:
    if root.is_file():
        return [root]
    patterns = _ignore_patterns(root) + list(extra_ignores or [])
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or _ignored(rel.as_posix(), patterns):
            continue
        if p.is_file() and (p.suffix in TEXT_SUFFIXES or p.name.startswith("requirements")):
            out.append(p)
    return out


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines_since(root: Path, base: str) -> dict[str, set[int]]:
    """Parse `git diff -U0 base` into {file: {changed line numbers in the new version}}."""
    diff = subprocess.run(
        ["git", "diff", "-U0", "--no-color", base, "--"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout
    result: dict[str, set[int]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[4:]
            current = None if path == "/dev/null" else path[2:] if path.startswith("b/") else path
            if current:
                result.setdefault(current, set())
        elif current and (m := _HUNK.match(line)):
            start, count = int(m.group(1)), int(m.group(2) or 1)
            result[current].update(range(start, start + count))
    return result


def build_context(target: str | Path, diff_base: str | None = None, exclude: list[str] | None = None) -> ReviewContext:
    root = Path(target).resolve()
    files = _walk(root, exclude)
    changed = None
    if diff_base:
        repo_root = root if root.is_dir() else root.parent
        changed = changed_lines_since(repo_root, diff_base)
        files = [f for f in files if f.resolve().relative_to(repo_root).as_posix() in changed]
    ctx_root = root if root.is_dir() else root.parent
    return ReviewContext(root=ctx_root, files=files, changed_lines=changed)
