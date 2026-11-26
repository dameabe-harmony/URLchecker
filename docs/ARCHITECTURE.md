# aiqc architecture

aiqc is a prototype quality-control system for code written by AI. It lives in this repository beside `app.py`, the URL monitor, which serves as its first real test subject.

## 1. The design principle

**AI can suggest problems, but only evidence gets reported.**

Two kinds of tool exist today. Some report whatever the model thinks, so developers reject most of their comments (56% for CodeRabbit in one study). Others report only fixed rules, so they miss logic errors. aiqc combines the two:

1. **Rule-based checks** report only patterns they can match exactly, with no guessing.
2. **Hypotheses** from Claude, a file or any other source are only *suspicions*. Each one must come with a test.
3. **The proof step** runs that test in a sandbox. A suspicion becomes a finding only if the test **fails on an assertion**. If the test passes, the suspicion is refuted. If it crashes, it proved nothing. Both of those are hidden.

As a result, every comment aiqc shows comes with evidence that a person can re-run.

## 2. Pipeline

```mermaid
flowchart LR
    A[Files to review<br/>whole repo or git diff] --> B[Layer 1: rule-based checks]
    B --> B1[Phantom packages<br/>PyPI lookup]
    B --> B2[Hard-coded secrets]
    B --> B3[Reviewer-manipulation text]
    B --> B4[Python AST rules<br/>incl. SSRF taint tracking]
    A --> C[Layer 2: hypotheses<br/>Claude or JSON file]
    B -. known findings .-> C
    C --> D[Layer 3: sandbox proof<br/>pytest on a throwaway copy]
    D -->|assert failed| P[PROVEN]
    D -->|test passed| R[REFUTED, hidden]
    D -->|crash / import error / timeout| U[UNVERIFIED, hidden]
    B1 & B2 & B3 & B4 --> S[STATIC / PROVEN]
    P & S --> E[Rank, de-duplicate, cap comments]
    E --> F[Text / Markdown / JSON<br/>exit code for CI]
    G[Agent command] --> H[Guard: PreToolUse hook] -->|destructive or phantom install| X[Deny]
```

The layers run in order of cost. Layer 1 is fast, needs no model, and runs on every change. Layers 2 and 3 are only worth their cost on risky changes, so in the product they would run only where Layer 1 or the diff points to risk.

## 3. Components

| Module | Responsibility |
|---|---|
| `aiqc/models.py` | `Finding`, `Hypothesis`, `Severity` and `Status` (`proven`, `static`, `unverified`, `refuted`) |
| `aiqc/context.py` | Finds the files to review, reads `.aiqcignore`, and parses `git diff -U0` into the set of changed lines |
| `aiqc/registry.py` | PyPI lookup with a per-run cache; can be swapped out for an offline or fake registry |
| `aiqc/checks/phantom_deps.py` | Checks each declared requirement and third-party import against PyPI. Flags packages that don't exist (DEP001/DEP004), are suspiciously new (DEP002), are unpinned (DEP003) or are imported but not declared (DEP005) |
| `aiqc/checks/secrets.py` | Known credential formats (AWS, GitHub, Anthropic, Slack, Discord webhook, Stripe, private keys), plus a generic check for high-entropy values assigned to names like `password` or `token`. Matches are masked in the output |
| `aiqc/checks/injection.py` | Flags text in the code that tries to instruct an AI reviewer or agent |
| `aiqc/checks/ast_rules.py` | 14 Python rule IDs (PY000–PY013). The SSRF rule follows untrusted input (Streamlit inputs, `input()`, `request.args`/`form`/`json`, `sys.argv`) through assignments and function parameters within a module, iterating until nothing new is found |
| `aiqc/hypotheses/llm.py` | Claude provider (`claude-opus-5-5`, structured JSON output, refusal fallback). Code is sent inside `<file>` delimiters, and the system prompt tells the model to treat it as untrusted data |
| `aiqc/hypotheses/loader.py` | Loads hypotheses from JSON, for hand-written proofs, other tools, or replaying model output |
| `aiqc/verify/sandbox.py` | The proof step (section 4) |
| `aiqc/pipeline.py` | Runs the layers and applies diff scope |
| `aiqc/report.py` | Ranks by severity, then evidence strength. Removes duplicates, caps comments (default 10) and renders the output |
| `aiqc/guard.py` | Claude Code `PreToolUse` hook (section 6) |
| `aiqc/bench.py` | Scores the pipeline against labelled cases (section 7) |
| `aiqc/cli.py` | `aiqc scan`, `aiqc guard`, `aiqc bench` |

## 4. The proof step

Inputs: the project root and a `Hypothesis` (claim, location, severity, pytest source).

1. **Copy** the project to a temporary directory, skipping `.git`, `.venv` and caches. The test can change or delete files without touching the real repository.
2. **Write** the test into a separate `aiqc_proof/` directory, with a `conftest.py` that blocks any socket connection outside localhost.
3. **Strip** environment variables ending in `_KEY`, `_TOKEN` or `_SECRET`, so a test can't read credentials.
4. **Run** pytest in a subprocess with a timeout (default 60 seconds) and a JUnit XML report.
5. **Classify** the result from the XML:

| Result | Status | Reported? |
|---|---|---|
| A test failed with `AssertionError` | `PROVEN` | Yes, with the assertion message as evidence |
| All tests passed | `REFUTED` | No |
| The test raised something else, failed to import, or collected nothing | `UNVERIFIED` | No |
| Timeout | `UNVERIFIED` | No |

The contract for test authors, enforced in the LLM prompt, is to **assert the correct behaviour**. A test written to assert that the bug exists would pass on buggy code and be marked "refuted", so a badly framed test fails safe and stays hidden rather than turning into a false alarm.

**What this covers.** It covers bugs a test can demonstrate: logic, error handling, wrong results. It doesn't cover design problems that no single test can show; those stay with the rule checks or, in the product, the codebase map (section 9).

## 5. The Claude layer

- **Request:** `client.beta.messages.create` with `output_config.format` set to a JSON schema, so the reply is always valid JSON. It also sets `output_config.effort` to `high`, and turns on the server-side refusal fallback (`fallbacks: "default"` with beta `server-side-fallback-2026-07-01`).
- **Input:** every Python file in scope inside `<project_files>`, plus the findings Layer 1 already produced, so the model doesn't repeat them.
- **Output:** up to 5 hypotheses, each with a self-contained pytest test that mocks the network, `sleep` and UI libraries.
- **Failure handling:** a refusal or unparseable reply returns no hypotheses. The scan still finishes with its Layer 1 results.
- **Model-agnostic by construction:** anything that returns `Hypothesis` objects can replace the provider. A better model means more hypotheses to try, but the proof step still decides what gets reported, so precision doesn't depend on the model.

## 6. Agent guard

`python -m aiqc guard` reads Claude Code's `PreToolUse` JSON on stdin. It denies a Bash command when it:

- **Deletes:** recursively force-deletes `/`, `~`, `*` or the current directory
- **Destroys data:** `DROP`/`TRUNCATE` statements, or `DELETE FROM` without `WHERE`
- **Rewrites git history:** force-push (`--force-with-lease` is allowed), `git reset --hard`, `git clean -f`
- **Tears down infrastructure:** `terraform destroy`, `kubectl delete`
- **Damages the system:** `curl | sh`, `chmod -R 777`, disk overwrites
- **Installs a package that doesn't exist on PyPI** via `pip install`

When it denies a command, it answers with `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}}`. It fails open on malformed input, so a broken hook never blocks work.

To enable it in `.claude/settings.json`:

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash",
  "hooks": [{"type": "command", "command": "python -m aiqc guard"}]}]}}
```

## 7. Measurement

`aiqc bench` runs the full pipeline on each directory in `bench/cases/`. Each case holds:
- code with planted bugs, or clean safe code (`clean_control`)
- `expected.json`, listing what should be reported (rule, file, line)
- optionally, `hypotheses.json` for the proof step

The bench reports the catch rate (recall) and how often warnings were right (precision), per case and per rule family. The two hygiene notes, DEP003 and DEP005, are left out of the score.

**Current result: 15 of 15 caught, 0 missed, 0 false alarms (14 cases).** The `leap_year_logic` case has three hypotheses:
- a true one, which is proven
- a false one, which is refuted and hidden
- one with a broken test, which stays unverified and hidden

That shows the proof step keeps only what it can demonstrate.

> These cases were written alongside the checks, so 100% is a regression baseline, **not** a market claim. Section 9 covers how to get a number that will stand up.

### Results on `app.py`

`aiqc scan . --hypotheses examples/app_hypotheses.json` reports:

| Severity | Location | Finding | Evidence |
|---|---|---|---|
| High | `app.py:38` | A rejected Discord webhook is never reported, so the user thinks alerts work | **Proven:** the test asserted the failure is reported; the function returned `None` |
| High | `app.py:41` | User-supplied webhook URL is fetched server-side (SSRF) | Taint: `st.sidebar.text_input` → `send_discord_alert` → `requests.post` |
| High | `app.py:48` | User-supplied target URL is fetched server-side (SSRF) | Taint: `st.sidebar.text_input` → `check_target` → `requests.get` |
| Medium | `app.py:57` | "Site down" and "text absent" return the same status | **Proven:** both returned `False` |
| Medium | `app.py:41` | The `requests.post` response is thrown away | Rule PY013 |
| Medium | `app.py:42` | A broad `except` that only prints | Rule PY011 |
| Low | `requirements.txt` | Unpinned `streamlit` and `requests` | Rule DEP003 |

The third hypothesis ("detection of the search string is broken") was refuted by its own test and correctly hidden.

## 8. Testing

There are 45 tests in `tests/`. They cover:
- every rule, including the cross-function SSRF check and false-positive controls
- the phantom-package checks against a fake registry
- each outcome of the proof step: proven, refuted, import error, crash, network blocked, timeout, and that the original files stay untouched
- the Claude provider against a fake client: request shape, prompt delimiters, refusal and bad-JSON handling
- the guard, for both deny and allow cases, the pip-install parsing, and the hook output format
- diff mode in a temporary git repo, plus the CLI exit codes and output formats

The bench is also run as a test with zero misses and zero false alarms required.

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/aiqc bench
.venv/bin/aiqc scan . --hypotheses examples/app_hypotheses.json
.venv/bin/aiqc scan . --llm            # needs Anthropic credentials
.venv/bin/aiqc scan . --diff origin/main --format markdown   # PR-comment style
```

## 9. From prototype to product

| Area | Prototype today | Product |
|---|---|---|
| **Languages** | Python only | TypeScript/JavaScript next, then Java and Go. Use tree-sitter for parsing and a sandbox runner per ecosystem (npm, Maven, Go) |
| **Context** | One module at a time; taint stays within a module | Whole-repo code graph covering call graph, data flow across files, and ownership and history. This is needed for privilege-escalation and design findings, the categories growing fastest (up 322% and 153% in Apiiro's data) |
| **Intent check** | None | Compare the diff with the PR description, ticket and existing tests, to catch "almost right" code |
| **Hypothesis sources** | Claude or a JSON file | Several models from different providers, plus a separate AI that argues against each finding before the proof step runs |
| **Sandbox** | Temp directory, socket block, env scrub, timeout | Containers (gVisor/Firecracker) with no network, CPU and memory limits, and cached dependency images per repo |
| **Proof types** | pytest assertion | Plus property-based tests (Hypothesis), exploit reproduction for security findings, and differential tests (old vs new behaviour) |
| **Where it runs** | CLI and CI exit code | GitHub/GitLab/Bitbucket/Azure DevOps apps that post inline comments, plus an MCP server so coding agents can check code as they write it |
| **Agent guard** | Regex deny-list for Bash | Policy engine covering actions on files, databases and the cloud; separates production from development; audit log |
| **Learning** | None | Record every accepted or dismissed comment and adjust thresholds and rules per team |
| **Measurement** | 14 self-written cases | (1) Real AI bugs mined from public repos: commits with AI co-author trailers followed by bug-fix commits. (2) The OpenSSF CVE Benchmark. (3) Martian's Code Review Bench. Publish recall *and* precision per category, plus the method |
| **Cost control** | All layers run when asked | Layer 1 on every change; models and sandbox only on risky diffs (auth, payments, data migrations, new dependencies) |

## 10. Known limitations

- **Taint tracking stays within one module.** Input passed through containers or class attributes isn't followed.
- **Diff mode compares paths against the scanned directory.** Run it from the repository root.
- **The network block works at the socket level inside pytest.** A test that starts its own subprocess can get around it. The product sandbox must enforce this at the container level.
- **Phantom-package checks know only PyPI.** Private indexes need an allowlist.
- **The Claude layer hasn't been run against the live API here.** This environment had no Anthropic credentials. Its request shape is unit-tested against a fake client and checked against the installed SDK's signature.
