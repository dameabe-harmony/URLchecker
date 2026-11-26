from aiqc.checks import phantom_deps
from aiqc.context import build_context


def test_phantom_and_new_and_unpinned(tmp_path, fake_registry):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\nnotreal-pkg==1.0\nbrandnew\n# comment\n-r other.txt\n")
    (tmp_path / "m.py").write_text("import os\nimport requests\nimport ghostlib\nimport yaml\nfrom . import x\nimport m\n")
    reg = fake_registry(missing={"notreal-pkg", "ghostlib"}, new={"brandnew"})
    found = {(f.rule_id, f.file, f.line) for f in phantom_deps.check(build_context(tmp_path), reg)}
    assert ("DEP001", "requirements.txt", 2) in found
    assert ("DEP002", "requirements.txt", 3) in found
    assert ("DEP003", "requirements.txt", 3) in found
    assert ("DEP004", "m.py", 3) in found
    assert ("DEP005", "m.py", 4) in found  # yaml -> PyYAML, not declared
    assert "os" not in reg.calls and "PyYAML" in reg.calls and "m" not in reg.calls
