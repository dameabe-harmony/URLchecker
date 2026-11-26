"""The proof step: run a hypothesis's test against a throwaway copy of the code.

A hypothesis becomes a finding only when its test fails on an assertion. A test that
crashes for another reason (bad import, typo) proves nothing and stays unverified.
A test that passes refutes the hypothesis. Network access is blocked inside the sandbox.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from ..context import SKIP_DIRS
from ..models import Finding, Hypothesis, Status

# Keeps tests from reaching the network: sockets to anything but localhost are refused.
_NO_NETWORK_CONFTEST = '''
import socket, pytest

_real_connect = socket.socket.connect

def _guarded_connect(self, address):
    host = address[0] if isinstance(address, tuple) else address
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ConnectionRefusedError(f"aiqc sandbox: network blocked ({host})")
    return _real_connect(self, address)

socket.socket.connect = _guarded_connect
'''


@dataclass
class Verdict:
    status: Status
    detail: str
    output: str = ""


def _copy_tree(src: Path, dst: Path) -> None:
    def ignore(_dir, names):
        return [n for n in names if n in SKIP_DIRS]
    shutil.copytree(src, dst, ignore=ignore, dirs_exist_ok=True)


def _classify(junit: Path, proc: subprocess.CompletedProcess) -> Verdict:
    out = (proc.stdout + proc.stderr)[-4000:]
    if not junit.exists():
        return Verdict(Status.UNVERIFIED, "test runner produced no report", out)
    root = ET.parse(junit).getroot()
    cases = root.iter("testcase")
    failures, errors, passed = [], [], 0
    for case in cases:
        f = case.find("failure")
        e = case.find("error")
        if f is not None:
            failures.append((f.get("message") or "") + "\n" + (f.text or ""))
        elif e is not None:
            errors.append((e.get("message") or "") + "\n" + (e.text or ""))
        elif case.find("skipped") is None:
            passed += 1
    if failures:
        text = failures[0]
        if "AssertionError" in text or "assert " in text:
            return Verdict(Status.PROVEN, text.strip().splitlines()[0][:300], out)
        return Verdict(Status.UNVERIFIED, "test crashed instead of failing an assertion: " + text.strip().splitlines()[0][:200], out)
    if errors:
        return Verdict(Status.UNVERIFIED, "test could not run: " + errors[0].strip().splitlines()[0][:200], out)
    if passed:
        return Verdict(Status.REFUTED, "test passed, so the suspected bug is not present", out)
    return Verdict(Status.UNVERIFIED, "no tests collected", out)


def run_hypothesis(project_root: Path, hyp: Hypothesis, timeout: float = 60.0) -> Verdict:
    with tempfile.TemporaryDirectory(prefix="aiqc-sbx-") as tmp:
        work = Path(tmp) / "project"
        _copy_tree(project_root, work)
        test_dir = Path(tmp) / "aiqc_proof"
        test_dir.mkdir()
        (test_dir / "conftest.py").write_text(_NO_NETWORK_CONFTEST)
        test_file = test_dir / f"test_{hyp.id.replace('-', '_')}.py"
        test_file.write_text(hyp.test_code)
        junit = Path(tmp) / "junit.xml"
        env = {k: v for k, v in os.environ.items() if not k.upper().endswith(("_KEY", "_TOKEN", "_SECRET"))}
        env["PYTHONPATH"] = str(work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cmd = [sys.executable, "-m", "pytest", str(test_dir), "-q", "-p", "no:cacheprovider",
               f"--junitxml={junit}", f"--rootdir={tmp}"]
        try:
            proc = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return Verdict(Status.UNVERIFIED, f"test timed out after {timeout:.0f}s")
        return _classify(junit, proc)


def verify_all(project_root: Path, hypotheses: list[Hypothesis], timeout: float = 60.0) -> list[Finding]:
    findings = []
    for hyp in hypotheses:
        verdict = run_hypothesis(project_root, hyp, timeout)
        findings.append(Finding(
            rule_id=f"HYP:{hyp.id}", category=hyp.category, severity=hyp.severity, status=verdict.status,
            file=hyp.file, line=hyp.line, message=hyp.claim, evidence=verdict.detail,
            fix_hint=hyp.meta.get("fix_hint", ""), source=hyp.source,
        ))
    return findings
