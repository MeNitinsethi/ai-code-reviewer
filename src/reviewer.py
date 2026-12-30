"""AST-based Python code reviewer (original code, stdlib only).

Parses source with the ast module -- the code is never executed -- and reports
complexity, naming, security smells, unused imports and style risks as a
severity-ranked Markdown report, like a first-pass human review.
"""
from __future__ import annotations
import ast, re
from dataclasses import dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SNAKE = re.compile(r"^_?[a-z][a-z0-9_]*$")
CAMEL = re.compile(r"^_?[A-Z][A-Za-z0-9]*$")
SECRET_NAME = re.compile(r"(password|passwd|secret|api_key|token)", re.I)
BRANCH_NODES = (ast.If, ast.For, ast.While, ast.And, ast.Or, ast.ExceptHandler,
                ast.comprehension, ast.IfExp)


@dataclass
class Finding:
    rule: str; severity: str; line: int; message: str; suggestion: str = ""


@dataclass
class Review:
    filename: str
    findings: list = field(default_factory=list)
    functions: int = 0; classes: int = 0; lines: int = 0

    @property
    def score(self) -> int:
        penalty = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
        return max(0, 100 - sum(penalty[f.severity] for f in self.findings))

    def by_severity(self):
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}


def cyclomatic_complexity(node) -> int:
    return 1 + sum(1 for n in ast.walk(node) if isinstance(n, BRANCH_NODES))


def _max_nesting(node, depth=0) -> int:
    best = depth
    for child in ast.iter_child_nodes(node):
        d = depth + 1 if isinstance(child, (ast.If, ast.For, ast.While, ast.With, ast.Try)) else depth
        best = max(best, _max_nesting(child, d))
    return best


def review_source(source: str, filename: str = "<memory>") -> Review:
    review = Review(filename=filename, lines=len(source.splitlines()))
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        review.findings.append(Finding("syntax-error", "critical", exc.lineno or 1,
            f"Code does not parse: {exc.msg}", "Fix the syntax before any other review."))
        return review

    imported, used_names = {}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name).split(".")[0]] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.name != "*":
                    imported[a.asname or a.name] = node.lineno
        elif isinstance(node, ast.Name):
            used_names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used_names.add(node.value.id)
    for name, line in imported.items():
        if name not in used_names:
            review.findings.append(Finding("unused-import", "low", line,
                f"Imported name {name!r} is never used.", "Remove the import."))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            review.functions += 1
            complexity = cyclomatic_complexity(node)
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            if complexity > 10:
                review.findings.append(Finding("complexity", "high", node.lineno,
                    f"Function {node.name!r} cyclomatic complexity {complexity} (>10).",
                    "Split into smaller functions; extract branches."))
            elif complexity > 6:
                review.findings.append(Finding("complexity", "medium", node.lineno,
                    f"Function {node.name!r} cyclomatic complexity {complexity} (>6).",
                    "Consider extracting helper functions."))
            if length > 50:
                review.findings.append(Finding("long-function", "medium", node.lineno,
                    f"Function {node.name!r} is {length} lines (>50).",
                    "Extract cohesive blocks into named helpers."))
            if not SNAKE.match(node.name):
                review.findings.append(Finding("naming", "low", node.lineno,
                    f"Function {node.name!r} is not snake_case.", "Rename to snake_case."))
            n_args = len(node.args.args) + len(node.args.kwonlyargs)
            if n_args > 5:
                review.findings.append(Finding("too-many-args", "medium", node.lineno,
                    f"Function {node.name!r} takes {n_args} arguments (>5).",
                    "Group related arguments into a dataclass."))
            for default in list(node.args.defaults) + list(node.args.kw_defaults):
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    review.findings.append(Finding("mutable-default", "high",
                        default.lineno, f"Mutable default argument in {node.name!r} is shared across calls.",
                        "Use None and create the value inside the function."))
            if _max_nesting(node) > 4:
                review.findings.append(Finding("deep-nesting", "medium", node.lineno,
                    f"Function {node.name!r} nests more than 4 levels deep.",
                    "Use guard clauses / early returns."))
            if not ast.get_docstring(node) and length > 10:
                review.findings.append(Finding("missing-docstring", "info", node.lineno,
                    f"Function {node.name!r} has no docstring.", "Add a one-line summary."))
        elif isinstance(node, ast.ClassDef):
            review.classes += 1
            if not CAMEL.match(node.name):
                review.findings.append(Finding("naming", "low", node.lineno,
                    f"Class {node.name!r} is not CamelCase.", "Rename to CamelCase."))
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else "")
            owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else ""
            if name in ("eval", "exec"):
                review.findings.append(Finding("security-eval", "critical", node.lineno,
                    f"{name}() executes arbitrary code.", "Use ast.literal_eval or a real parser."))
            if owner == "os" and name == "system":
                review.findings.append(Finding("security-shell", "high", node.lineno,
                    "os.system() runs a shell command string.",
                    "Use subprocess with an argument list."))
            if owner == "pickle" and name in ("load", "loads"):
                review.findings.append(Finding("security-pickle", "high", node.lineno,
                    "pickle deserialisation can execute arbitrary code.",
                    "Use JSON or a signed, trusted format only."))
            if name in ("run", "Popen", "call") and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value
                    for kw in node.keywords):
                review.findings.append(Finding("security-shell", "high", node.lineno,
                    "subprocess with shell=True risks command injection.",
                    "Pass an argument list with shell=False."))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and SECRET_NAME.search(target.id) \
                        and isinstance(node.value, ast.Constant) \
                        and isinstance(node.value.value, str) and node.value.value:
                    review.findings.append(Finding("hardcoded-secret", "critical", node.lineno,
                        f"Hardcoded secret assigned to {target.id!r}.",
                        "Read it from the environment / a secret manager."))
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                review.findings.append(Finding("bare-except", "medium", node.lineno,
                    "Bare except: swallows every error, including KeyboardInterrupt.",
                    "Catch the specific exception you expect."))

    review.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.line))
    return review


def review_file(path: str) -> Review:
    with open(path, encoding="utf-8") as fh:
        return review_source(fh.read(), filename=path)


def markdown_report(review: Review) -> str:
    counts = review.by_severity()
    lines = [f"# Code Review — `{review.filename}`", "",
             f"**Score: {review.score}/100** · {review.lines} lines · "
             f"{review.functions} functions · {review.classes} classes", "",
             "| Severity | Count |", "|---|---|"]
    lines += [f"| {s} | {counts[s]} |" for s in SEVERITIES]
    lines += ["", "## Findings", ""]
    if not review.findings:
        lines.append("No findings. Clean first pass.")
    for f in review.findings:
        lines.append(f"- **[{f.severity.upper()}]** line {f.line} `{f.rule}` — {f.message}")
        if f.suggestion:
            lines.append(f"  - Suggestion: {f.suggestion}")
    return "\n".join(lines) + "\n"


SAMPLE_BAD_CODE = """
import os
import json
import pickle

api_key = "hardcoded-example-value"

def ProcessData(items, cache=[]):
    try:
        result = eval(items[0])
    except:
        result = None
    os.system("echo " + str(result))
    return pickle.loads(items[1])
"""
