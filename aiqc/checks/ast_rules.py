"""Rule-based checks for patterns AI-generated Python commonly gets wrong.

Every rule is precise enough to report without an AI in the loop (status STATIC).
The SSRF rule follows untrusted input across assignments and function calls in a module.
"""
from __future__ import annotations

import ast

from ..context import ReviewContext
from ..models import Finding, Severity, Status

HTTP_FUNCS = {"get", "post", "put", "patch", "delete", "head", "request", "options"}
HTTP_MODULES = {"requests", "httpx"}
# Calls whose return value is controlled by whoever uses the app.
UNTRUSTED_SOURCES = {
    "input", "text_input", "text_area", "chat_input",     # builtins, Streamlit
    "getenv_untrusted",
}
UNTRUSTED_ATTR_CHAINS = {
    ("request", "args"), ("request", "form"), ("request", "values"), ("request", "json"),
    ("request", "query_params"), ("sys", "argv"),
}
LOG_ONLY_CALLS = {"print", "debug", "info", "warning", "warn", "error", "exception", "log", "write"}


def _dotted(node: ast.AST) -> list[str]:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.extend(reversed(_dotted(node.func)))
    return list(reversed(parts))


def _is_http_call(call: ast.Call) -> bool:
    d = _dotted(call.func)
    return len(d) >= 2 and d[0] in HTTP_MODULES and d[-1] in HTTP_FUNCS or d[-1:] == ["urlopen"]


def _kw(call: ast.Call, name: str):
    return next((k for k in call.keywords if k.arg == name), None)


def _is_untrusted_expr(node: ast.AST, tainted: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
        if isinstance(sub, ast.Call):
            d = _dotted(sub.func)
            if d and d[-1] in UNTRUSTED_SOURCES:
                return True
        if isinstance(sub, (ast.Attribute, ast.Subscript)):
            d = _dotted(sub.value if isinstance(sub, ast.Subscript) else sub)
            if any(tuple(d[i:i + 2]) in UNTRUSTED_ATTR_CHAINS for i in range(len(d) - 1)):
                return True
    return False


class _Taint:
    """Module-level taint: names (globals or function params) that hold untrusted input."""

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.scopes: dict[str, set[str]] = {"<module>": set(), **{f: set() for f in self.funcs}}
        self._solve()

    def _scope_of(self, node: ast.AST) -> str:
        for name, fn in self.funcs.items():
            if fn.lineno <= getattr(node, "lineno", -1) <= (fn.end_lineno or fn.lineno):
                return name
        return "<module>"

    def tainted_in(self, scope: str) -> set[str]:
        return self.scopes[scope] | (self.scopes["<module>"] if scope != "<module>" else set())

    def _solve(self) -> None:
        changed = True
        while changed:
            changed = False
            for node in ast.walk(self.tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    scope = self._scope_of(node)
                    if _is_untrusted_expr(node.value, self.tainted_in(scope)):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for t in targets:
                            for n in ast.walk(t):
                                if isinstance(n, ast.Name) and n.id not in self.scopes[scope]:
                                    self.scopes[scope].add(n.id)
                                    changed = True
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in self.funcs:
                    fn = self.funcs[node.func.id]
                    tainted = self.tainted_in(self._scope_of(node))
                    params = [a.arg for a in fn.args.args]
                    for i, arg in enumerate(node.args):
                        if i < len(params) and _is_untrusted_expr(arg, tainted) and params[i] not in self.scopes[fn.name]:
                            self.scopes[fn.name].add(params[i])
                            changed = True
                    for kw in node.keywords:
                        if kw.arg in params and _is_untrusted_expr(kw.value, tainted) and kw.arg not in self.scopes[fn.name]:
                            self.scopes[fn.name].add(kw.arg)
                            changed = True


SECRET_WORDS = ("token", "password", "secret", "otp", "api_key", "session", "salt", "nonce")


def _uses_random(node: ast.AST) -> bool:
    return any(isinstance(c, ast.Call) and _dotted(c.func)[:1] == ["random"] for c in ast.walk(node))


def _handler_only_logs(handler: ast.ExceptHandler) -> bool:
    for stmt in handler.body:
        if isinstance(stmt, (ast.Pass, ast.Continue)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            d = _dotted(stmt.value.func)
            if d and d[-1] in LOG_ONLY_CALLS:
                continue
        return False
    return True


def _broad(handler: ast.ExceptHandler) -> bool:
    t = handler.type
    if t is None:
        return True
    names = [t] if not isinstance(t, ast.Tuple) else list(t.elts)
    return any(isinstance(n, ast.Name) and n.id in {"Exception", "BaseException"} for n in names)


def check_source(rel: str, source: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return [Finding("PY000", "syntax-error", Severity.HIGH, Status.PROVEN, rel, e.lineno or 0,
                        f"File does not parse: {e.msg}", evidence="ast.parse raised SyntaxError")]
    out: list[Finding] = []
    taint = _Taint(tree)

    def add(rule, cat, sev, node, msg, fix, evidence=""):
        out.append(Finding(rule, cat, sev, Status.STATIC, rel, getattr(node, "lineno", 0), msg, evidence, fix))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            d = _dotted(node.func)
            name = d[-1] if d else ""
            if _is_http_call(node):
                if d[0] in HTTP_MODULES and not _kw(node, "timeout") and not any(k.arg is None for k in node.keywords):
                    add("PY001", "missing-timeout", Severity.MEDIUM, node,
                        f"`{'.'.join(d)}` has no timeout; one slow server hangs this code forever.",
                        "Pass timeout=(connect, read), e.g. timeout=10.")
                v = _kw(node, "verify")
                if v is not None and isinstance(v.value, ast.Constant) and v.value.value is False:
                    add("PY002", "tls-disabled", Severity.HIGH, node,
                        "TLS certificate checking is turned off (verify=False).",
                        "Remove verify=False; point verify= at a CA bundle if you need a private CA.")
                url_arg = node.args[0] if node.args else (_kw(node, "url").value if _kw(node, "url") else None)
                if url_arg is not None and _is_untrusted_expr(url_arg, taint.tainted_in(taint._scope_of(node))):
                    add("PY003", "ssrf", Severity.HIGH, node,
                        f"`{'.'.join(d)}` fetches a URL that comes from user input (server-side request forgery).",
                        "Allow only http/https, resolve the host and reject private, loopback and link-local addresses "
                        "(e.g. 169.254.169.254 cloud metadata) before fetching.",
                        evidence="untrusted input reaches the URL argument")
            if d[:1] == ["subprocess"] or d[:2] == ["os", "system"] or d[:2] == ["os", "popen"]:
                sh = _kw(node, "shell")
                shell_true = sh is not None and isinstance(sh.value, ast.Constant) and sh.value.value is True
                first = node.args[0] if node.args else None
                dynamic = first is not None and not isinstance(first, (ast.Constant, ast.List))
                if (shell_true or d[:1] == ["os"]) and dynamic:
                    add("PY004", "command-injection", Severity.HIGH, node,
                        "Shell command built from a variable; crafted input can run arbitrary commands.",
                        "Pass a list of arguments with shell=False, or validate with shlex.quote.")
            if isinstance(node.func, ast.Name) and name in {"eval", "exec"} and node.args and not isinstance(node.args[0], ast.Constant):
                add("PY005", "code-injection", Severity.HIGH, node, f"`{name}()` runs dynamic code.",
                    "Use ast.literal_eval for data, or a dispatch table instead of eval.")
            if name in {"execute", "executemany", "raw"} and node.args:
                q = node.args[0]
                if isinstance(q, ast.JoinedStr) or (isinstance(q, ast.BinOp) and isinstance(q.op, (ast.Mod, ast.Add))) or (
                        isinstance(q, ast.Call) and _dotted(q.func)[-1:] == ["format"]):
                    add("PY006", "sql-injection", Severity.HIGH, node,
                        "SQL query built with string formatting.",
                        "Use parameters: cursor.execute('... WHERE id = %s', (value,)).")
            if d[:1] == ["hashlib"] and name in {"md5", "sha1"}:
                add("PY008", "weak-hash", Severity.LOW, node, f"`hashlib.{name}` is broken for security uses.",
                    "Use hashlib.sha256 for integrity, and bcrypt/argon2/scrypt for passwords.")
            if d[:2] == ["yaml", "load"] and not _kw(node, "Loader"):
                add("PY009", "unsafe-deserialization", Severity.HIGH, node, "yaml.load without a safe Loader can run code.",
                    "Use yaml.safe_load.")
            if d[:1] == ["pickle"] and name in {"load", "loads"}:
                add("PY009", "unsafe-deserialization", Severity.MEDIUM, node, "pickle can run code from untrusted data.",
                    "Use JSON, or only unpickle data you produced and signed.")

        elif isinstance(node, ast.Assign) and _uses_random(node.value) and any(
                any(w in n.id.lower() for w in SECRET_WORDS)
                for t in node.targets for n in ast.walk(t) if isinstance(n, ast.Name)):
            add("PY007", "weak-randomness", Severity.MEDIUM, node,
                "`random` is predictable and unsafe for tokens or passwords.",
                "Use the `secrets` module (secrets.token_urlsafe, secrets.choice).")

        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                add("PY010", "bare-except", Severity.MEDIUM, node,
                    "Bare `except:` also catches KeyboardInterrupt and SystemExit.",
                    "Catch the specific exceptions you expect.")
            if _broad(node) and _handler_only_logs(node):
                add("PY011", "swallowed-error", Severity.MEDIUM, node,
                    "Broad exception caught and only printed or ignored; callers are told everything worked.",
                    "Catch specific exceptions and return/raise a failure the caller (and user) can see.")

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults + node.args.kw_defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    add("PY012", "mutable-default", Severity.MEDIUM, default,
                        f"Mutable default argument in `{node.name}()` is shared across calls.",
                        "Default to None and create the list/dict inside the function.")

        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and _is_http_call(node.value):
            d = _dotted(node.value.func)
            if d[-1] in {"post", "put", "patch", "delete", "request"}:
                add("PY013", "unchecked-response", Severity.MEDIUM, node,
                    f"Result of `{'.'.join(d)}` is thrown away, so a 4xx/5xx failure goes unnoticed.",
                    "Keep the response and call raise_for_status() (or check status_code) and surface the failure.")
    return out


def check(ctx: ReviewContext) -> list[Finding]:
    findings = []
    for f in ctx.python_files():
        findings.extend(check_source(ctx.rel(f), ctx.read(f)))
    return findings
