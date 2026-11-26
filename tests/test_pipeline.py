import json
import subprocess

from aiqc import bench, cli
from aiqc.context import build_context
from aiqc.hypotheses import loader
from aiqc.models import Status
from aiqc.pipeline import run


def test_bench_perfect_on_labelled_cases(root, fake_registry):
    reg = fake_registry(missing={"fastapi-auth-middlewarez-pro", "fastapi_jwt_autoguardx"})
    s = bench.score_all(root / "bench" / "cases", registry=reg)
    assert (s["fn"], s["fp"]) == (0, 0), [c for c in s["cases"] if c["fn"] or c["fp"]]
    assert s["tp"] >= 15


def test_app_hypotheses_end_to_end(root, fake_registry):
    ctx = build_context(root)
    hyps = loader.load(root / "examples" / "app_hypotheses.json")
    res = run(ctx, registry=fake_registry(), hypotheses=hyps)
    status = {f.rule_id: f.status for f in res.findings if f.rule_id.startswith("HYP:")}
    assert status == {
        "HYP:discord-failure-silent": Status.PROVEN,
        "HYP:error-looks-like-absent": Status.PROVEN,
        "HYP:found-detection-wrong": Status.REFUTED,
    }
    assert all(f.file == "app.py" or f.file == "requirements.txt" for f in res.findings)  # .aiqcignore respected


def test_diff_mode_only_reports_changed_lines(tmp_path, fake_registry):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "t@t")
    git("config", "user.name", "t")
    (tmp_path / "old.py").write_text("import requests\nrequests.get('https://a')\n")
    git("add", ".")
    git("commit", "-qm", "base")
    (tmp_path / "old.py").write_text("import requests\nrequests.get('https://a')\nrequests.get('https://b')\n")
    res = run(build_context(tmp_path, diff_base="HEAD"), registry=fake_registry())
    assert [(f.rule_id, f.line) for f in res.findings] == [("PY001", 3)]


def test_cli_json_and_exit_code(root, capsys):
    code = cli.main(["scan", str(root), "--offline", "--format", "json", "--fail-on", "high"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1  # SSRF findings are high severity
    assert {f["rule_id"] for f in data["findings"]} >= {"PY003", "PY011", "PY013"}
    assert cli.main(["scan", str(root), "--offline", "--fail-on", "never", "--format", "markdown"]) == 0
    assert "| 🟠 High |" in capsys.readouterr().out
