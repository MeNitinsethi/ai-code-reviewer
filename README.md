# AI Code Reviewer — AST-Based First-Pass Review

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/MeNitinsethi/ai-code-reviewer/blob/main/notebook.ipynb)

## The layman story
Before a senior engineer reads your code, a careful assistant can do the
first pass: "this function is doing twelve jobs, that password is written in
plain text, this import is never used, that `eval` is dangerous." This
project is that assistant. It reads Python the way Python itself does — as an
abstract syntax tree (AST) — so it understands structure instead of guessing
from text, and it never runs the code it reviews.

**Why it is used:** human review time is scarce and best spent on design and
logic. Mechanical checks (complexity, naming, security smells, dead imports)
are exactly what a machine should catch first, in CI, on every pull request.

**Where else it is usable:** pre-commit hooks, student feedback, legacy-code
audits, interview take-home screening, and as the deterministic layer under an
LLM reviewer (facts first, opinions second).

**How Nitin can explain he worked on it:** "I built an AST-based reviewer:
cyclomatic complexity per function, length and nesting limits, snake_case /
CamelCase naming, unused-import detection by name-use analysis, mutable
defaults, bare excepts, and security rules for eval/exec, os.system,
shell=True, pickle and hardcoded secrets. Findings are severity-ranked with a
0–100 score and rendered as a Markdown report a team can paste into a PR."

## Architecture
```
source -> ast.parse (never executed) -> rule walkers
       -> Finding(rule, severity, line, message, suggestion)
       -> score + markdown_report()
```
- `src/reviewer.py` — rules, scoring, Markdown report, sample bad code.
- `src/demo.py` — reviews the sample and a clean snippet.
- `tests/` — 9 tests. `notebook.ipynb` — explained walkthrough.

## Run it
```bash
pip install -r requirements.txt
python -m src.demo
python -m unittest discover -s tests -v
```

## Credit
Inspiration: Instagram @jaggs.hq "30 AI Projects" list (reference only).
All code here is original; no third-party code was copied.
