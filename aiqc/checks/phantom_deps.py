"""Catches made-up ("hallucinated") packages before anyone installs them.

AI models invent plausible package names about 20% of the time in published studies,
and repeat the same names, so attackers register them ("slopsquatting"). We check
every declared dependency and every third-party import against the real registry.
"""
from __future__ import annotations

import ast
import re
import sys

from ..context import ReviewContext
from ..models import Finding, Severity, Status
from ..registry import age_days

# Import name -> distribution name where they differ.
IMPORT_TO_DIST = {
    "yaml": "PyYAML", "cv2": "opencv-python", "PIL": "Pillow", "sklearn": "scikit-learn",
    "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
    "jwt": "PyJWT", "Crypto": "pycryptodome", "OpenSSL": "pyOpenSSL", "magic": "python-magic",
    "attr": "attrs", "google": None, "pkg_resources": "setuptools", "serial": "pyserial",
    "docx": "python-docx", "pptx": "python-pptx", "fitz": "PyMuPDF", "MySQLdb": "mysqlclient",
    "psycopg2": "psycopg2-binary", "zmq": "pyzmq", "usb": "pyusb", "git": "GitPython",
}
NEW_PACKAGE_DAYS = 60
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _declared_requirements(ctx: ReviewContext) -> list[tuple[str, str, int, str]]:
    """(file, package, line, raw_line) for requirements*.txt entries."""
    out = []
    for f in ctx.files:
        if not (f.name.startswith("requirements") and f.suffix == ".txt"):
            continue
        for i, raw in enumerate(ctx.read(f).splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http")):
                continue
            if m := _REQ_NAME.match(line):
                out.append((ctx.rel(f), m.group(1), i, line))
    return out


def _local_modules(ctx: ReviewContext) -> set[str]:
    names = set()
    for f in ctx.python_files():
        rel = ctx.rel(f)
        parts = rel.split("/")
        names.add(parts[0].removesuffix(".py"))
        names.add(f.stem)
    return names


def check(ctx: ReviewContext, registry) -> list[Finding]:
    findings: list[Finding] = []
    declared = _declared_requirements(ctx)

    for rel, pkg, line, raw in declared:
        info = registry.lookup(pkg)
        if not info.exists:
            findings.append(Finding(
                "DEP001", "phantom-dependency", Severity.CRITICAL, Status.PROVEN, rel, line,
                f"Declared dependency '{pkg}' does not exist on PyPI.",
                evidence=f"GET https://pypi.org/pypi/{pkg}/json -> 404",
                fix_hint="Likely an AI-invented name. Anyone can register it and ship malware to you. Remove it or find the real package.",
            ))
            continue
        days = age_days(info)
        if days is not None and days < NEW_PACKAGE_DAYS:
            findings.append(Finding(
                "DEP002", "suspicious-dependency", Severity.HIGH, Status.PROVEN, rel, line,
                f"Dependency '{pkg}' was first published {days:.0f} days ago ({info.release_count} release(s)).",
                evidence=f"PyPI first upload: {info.first_release:%Y-%m-%d}",
                fix_hint="Brand-new packages with familiar-sounding names are how slopsquatting attacks land. Confirm the maintainer before installing.",
            ))
        if not re.search(r"(==|~=|<=|<)", raw):
            findings.append(Finding(
                "DEP003", "unpinned-dependency", Severity.LOW, Status.STATIC, rel, line,
                f"Dependency '{pkg}' has no version pin, so every install can pull a different release.",
                fix_hint=f"Pin it, e.g. '{pkg}==<tested version>', and update deliberately.",
            ))

    declared_names = {p.lower().replace("_", "-") for _, p, _, _ in declared}
    local = _local_modules(ctx)
    stdlib = set(sys.stdlib_module_names)
    seen: set[str] = set()
    for f in ctx.python_files():
        try:
            tree = ast.parse(ctx.read(f))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods = [(a.name.split(".")[0], node.lineno) for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mods = [(node.module.split(".")[0], node.lineno)]
            else:
                continue
            for mod, lineno in mods:
                if mod in stdlib or mod in local or mod == "__future__" or mod in seen:
                    continue
                dist = IMPORT_TO_DIST.get(mod, mod)
                if dist is None:
                    continue
                seen.add(mod)
                rel = ctx.rel(f)
                info = registry.lookup(dist)
                if not info.exists:
                    findings.append(Finding(
                        "DEP004", "phantom-dependency", Severity.HIGH, Status.PROVEN, rel, lineno,
                        f"Import '{mod}' is not provided by any PyPI package named '{dist}'.",
                        evidence=f"GET https://pypi.org/pypi/{dist}/json -> 404",
                        fix_hint="The module may be invented. If it is a private package, add it to an allowlist; otherwise replace it.",
                    ))
                elif dist.lower().replace("_", "-") not in declared_names and declared:
                    findings.append(Finding(
                        "DEP005", "undeclared-dependency", Severity.LOW, Status.STATIC, rel, lineno,
                        f"'{mod}' is imported but not listed in requirements.",
                        fix_hint=f"Add '{dist}' to requirements so installs are reproducible.",
                    ))
    return findings
