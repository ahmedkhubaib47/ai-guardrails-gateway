# Contributing

Contributions are welcome, with two ground rules that keep the project
honest:

1. **Every detector change ships with corpus cases.** Add labeled cases
   to `src/ai_guardrails_gateway/evaluate.py` covering both the attack
   shape you catch and a benign near-miss, then rerun
   `python scripts/run_evaluation.py` and report the metric movement.
   Do not remove evasion cases to raise the score; if a change closes a
   known miss, say so in the pull request and update the README numbers.
2. **Findings never carry raw values.** A `Finding` records the category,
   kind, span, and score -- never the matched secret or identifier, and
   never raw prompt text. The audit log follows the same rule.

## Development setup

```bash
python -m venv .venv
.venv/bin/pip install pytest PyYAML
.venv/bin/python -m pytest -q
.venv/bin/python scripts/run_evaluation.py
```

The runtime is standard-library only; PyYAML is optional and needed only
for `.yaml` policy files. Please keep it that way -- new runtime
dependencies need a strong justification.

## Style

- American spelling in code, comments, and documentation.
- Deterministic behavior: no network calls, no model calls, no
  randomness in detectors. Clocks are injectable for tests.
- Policy changes go in both `policies/default_policy.yaml` and
  `policies/default_policy.json`; a test asserts they stay identical.
