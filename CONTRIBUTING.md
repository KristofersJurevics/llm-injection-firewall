# Contributing to pifw

Thanks for taking a look. pifw is small on purpose, so most contributions are a rule, a test, or a few eval
rows. Smaller, well-scoped tasks are tagged
[good first issue](https://github.com/Saivignesh-1177/llm-injection-firewall/labels/good%20first%20issue).

## Setup

No dependencies. Python 3.10 or newer.

```bash
git clone https://github.com/Saivignesh-1177/llm-injection-firewall && cd llm-injection-firewall
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
python -m unittest -v
python -m pifw --eval data/eval.jsonl
```

CI runs the same two commands on Python 3.10 and 3.12.

## Adding or changing a rule

1. Add a `Rule` to `RULES` in [`pifw/rules.py`](pifw/rules.py): next free `PI-0xx` id, a short name, a
   pattern built with `_r()`, a weight between 0 and 1, and the OWASP LLM Top 10 (2025) category.
   Patterns match the **normalized** text, so write them in lowercase and don't try to handle zero-width
   characters or homoglyphs yourself.
2. Keep regexes bounded (`.{0,40}`, not `.*`). Unbounded repetition next to alternation is how a scanner gets
   a catastrophic-backtracking hang, and that is a security bug here.
3. Add at least one attack **and one benign near-miss** to [`data/build_eval.py`](data/build_eval.py), then
   regenerate the set with `python data/build_eval.py`. A rule without a near-miss usually has false
   positives nobody has looked for yet.
4. Add a unit test in [`tests/test_firewall.py`](tests/test_firewall.py).
5. Update the rule table in the README.

The eval gate in CI fails if precision or recall drops below 0.90. Please don't loosen that gate to make a
PR pass; say in the PR why the rule is worth a trade-off instead.

## Pull requests

- One change per PR, with a short description of what it catches or fixes and the before/after eval output.
- No new runtime dependencies. An optional extra (for example a classifier stage) is fine if the default
  install stays stdlib-only.
- Tests pass locally (`python -m unittest -v`).

## Reporting security problems

Please don't open a public issue. Use private reporting as described in [SECURITY.md](SECURITY.md).

## Code of conduct

This project follows the [Contributor Covenant, version 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for how to report a problem.
