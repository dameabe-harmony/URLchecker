from aiqc.models import Hypothesis, Severity, Status
from aiqc.verify.sandbox import run_hypothesis


def hyp(test_code):
    return Hypothesis("h1", "mod.py", 1, "logic", Severity.MEDIUM, "claim", test_code)


def project(tmp_path):
    (tmp_path / "mod.py").write_text("def add(a, b):\n    return a - b\n")
    return tmp_path


def test_failing_assert_is_proven(tmp_path):
    v = run_hypothesis(project(tmp_path), hyp("from mod import add\ndef test_x():\n    assert add(2, 2) == 4\n"))
    assert v.status == Status.PROVEN


def test_passing_test_refutes(tmp_path):
    v = run_hypothesis(project(tmp_path), hyp("from mod import add\ndef test_x():\n    assert add(2, 2) == 0\n"))
    assert v.status == Status.REFUTED


def test_import_error_is_not_proof(tmp_path):
    v = run_hypothesis(project(tmp_path), hyp("from nope import add\ndef test_x():\n    assert add(2, 2) == 4\n"))
    assert v.status == Status.UNVERIFIED


def test_crash_is_not_proof(tmp_path):
    v = run_hypothesis(project(tmp_path), hyp("def test_x():\n    raise KeyError('boom')\n"))
    assert v.status == Status.UNVERIFIED


def test_network_is_blocked(tmp_path):
    code = "import socket\ndef test_net():\n    s = socket.socket()\n    s.settimeout(3)\n    s.connect(('93.184.215.14', 80))\n"
    v = run_hypothesis(project(tmp_path), hyp(code))
    assert v.status == Status.UNVERIFIED and "network blocked" in v.detail


def test_timeout(tmp_path):
    v = run_hypothesis(project(tmp_path), hyp("import time\ndef test_x():\n    time.sleep(30)\n"), timeout=3)
    assert v.status == Status.UNVERIFIED and "timed out" in v.detail


def test_original_project_untouched(tmp_path):
    p = project(tmp_path)
    run_hypothesis(p, hyp("import pathlib\ndef test_x():\n    pathlib.Path('mod.py').write_text('x')\n    assert False\n"))
    assert "return a - b" in (p / "mod.py").read_text()
