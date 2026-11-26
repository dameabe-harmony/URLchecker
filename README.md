# URLchecker + aiqc

This repository holds two things:

- **`app.py`**: a Streamlit app that watches a web page for a piece of text and sends a Discord alert when it appears (`streamlit run app.py`).
- **`aiqc/`**: a prototype quality-control tool for AI-written code. It reports only what it can back with evidence: an exact rule match, a registry lookup, or a test that failed in a sandbox. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q                                   # 45 tests
.venv/bin/aiqc bench                                            # catch rate and false alarms on labelled cases
.venv/bin/aiqc scan . --hypotheses examples/app_hypotheses.json # review app.py, with proof tests
.venv/bin/aiqc scan . --llm                                     # let Claude propose hypotheses (needs Anthropic credentials)
```

To add the agent guard, put this in `.claude/settings.json`:

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python -m aiqc guard"}]}]}}
```
