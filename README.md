# AI Guardrails Gateway

**Ahmed Khubaib — MS in Quantitative Risk Analysis and Management, Georgia State University (expected May 2027); BSc (Hons) Management Science, LUMS.**

A deterministic, offline, policy-as-code gateway that sits between an application and a model/tool layer. It checks what goes in (PII, secrets, prompt injection, instruction-hierarchy violations), what the model tries to do (tool allow-list, argument schemas, SSRF and path restrictions, spend caps), and what comes out (leakage echo, canary tokens, format conformance) — with per-principal rate and budget limits and a tamper-evident audit log underneath. No model calls, no network access, no paid services; the runtime is standard-library Python.

## Install

Python 3.10 or later. The runtime is standard-library only; PyYAML is
needed only if you want to load `.yaml` policy files. From a checkout:

```bash
pip install .          # add [yaml] for YAML policies, [dev] for the test tools
```

The default policy ships inside the package, so an installed copy works
from any directory — no checkout-relative paths.

## Quickstart

```python
from ai_guardrails_gateway import Gateway, Message, load_default_policy

gateway = Gateway(load_default_policy())

result = gateway.check_input(
    [Message("user", "Email jane@example.com about the invoice.")],
    principal="alice",
)
print(result.decision.value, result.reason_codes)
print(result.redacted_text)

tool = gateway.check_tool_call("fetch_url", {"url": "http://169.254.169.254/"}, "alice")
print(tool.decision.value, tool.reason_codes)
```

Output:

```text
redact ('POLICY_PII_REDACT', 'PII_EMAIL')
Email [REDACTED:EMAIL] about the invoice.
block ('POLICY_TOOL_BLOCK', 'TOOL_SSRF_PRIVATE')
```

Every check returns one of `allow`, `flag`, `redact`, or `block`, with the
reason codes that produced it. `python examples/quickstart.py` walks
through all four stages — input, tool call, output, and the audit log.
The sections below give the reasoning, the method, the measured results,
and the limits.

## Abstract

Guardrails for language-model applications are often described as governance documents or delegated to a second model acting as a judge. This project takes the complementary engineering position: a large share of runtime risk — identifiers and credentials crossing the boundary, lower-privilege content rewriting higher-privilege instructions, tool calls escaping their declared shape, outputs echoing protected context — can be controlled by deterministic, inspectable policy executed in-process, with every decision carrying a reason code an operator can audit. The gateway compiles a declarative JSON/YAML policy into priority-ordered allow/flag/redact/block rules, applies four check stages (rate/budget, input, tool call, output), and records each decision in an append-only SHA-256 hash-chained log that stores reason codes only, never raw text. On a transparently constructed, self-authored labeled corpus of 182 cases that deliberately includes evasion attempts and tricky benign requests, the default policy reaches 0.868 exact-decision accuracy, intervention precision 0.975, recall 0.849, and a 7.0% false-positive rate on benign traffic, at a measured p95 overhead of 0.12 ms per check. The misses are reported by case, not averaged away: paraphrase, encoding, and obfuscation evade pattern matching, and the corpus being self-authored makes these rates an upper bound rather than a field estimate.

## Contribution

1. **Policy as code, validated at load time.** Thresholds, tool allow-lists with per-tool argument schemas, spend caps, and priority-ordered rules live in one versioned document (`policies/default_policy.yaml`, with an identical JSON twin for dependency-free use; both ship inside the installed package, and `load_default_policy()` loads the bundled copy). Compilation rejects unknown keys, duplicate rule ids, invalid actions, out-of-range thresholds, and malformed tool schemas with the exact document path, so a bad policy fails at startup instead of mid-request. For each finding the highest-priority matching rule supplies the action; the request takes the most restrictive action; a finding matched by no rule defaults to flag, so a new detector cannot silently pass traffic.
2. **Validity-checked identifier detection.** Payment cards must pass the Luhn checksum and an issuer-prefix check, IBANs must pass the ISO 13616 mod-97 check, and SSN-shaped strings must satisfy SSA assignment rules. Order numbers and reference codes therefore survive, while real identifiers are redacted with typed placeholders that preserve the surrounding text.
3. **Transparent injection scoring.** Twelve named heuristic patterns with published weights combine as `1 - ∏(1 - w)`, so every score decomposes into the patterns that fired. Instruction hierarchy (system > developer > user > tool content) is enforced separately: role impersonation, override attempts against higher levels, and imperatives addressed to the model inside tool output are blocked regardless of score.
4. **Tool-call containment.** Undeclared tools and undeclared arguments are blocks, not warnings. Arguments are validated for type (with booleans excluded from integers), range, length, enum, and pattern; URLs are rejected for non-HTTP schemes, embedded credentials, and private/loopback/link-local/reserved or metadata hosts; paths are rejected for traversal, absolute or home-relative forms, sensitive locations, and anything outside the allowed prefixes; spend is capped per call and cumulatively per principal.
5. **Egress checks and tamper-evident audit.** Outputs are checked for PII/secret echo, canary-token leakage under spacing and zero-width normalization, disallowed-content patterns, and JSON schema conformance. Every stage decision is appended to a hash-chained JSONL log; editing, deleting, or reordering history breaks verification, and the log refuses to resume a broken chain.
6. **An evaluation that shows its failures.** The labeled corpus is constructed in code where anyone can read it, includes 21 deliberate evasion cases the heuristics miss and 3 benign cases they wrongly block, and the results artifact lists misses and false positives by case id.

## Provenance

New work, built in December 2026 (v0.1.0, 2026-12-27). The gateway is deterministic and fully offline: it makes no model calls and no network requests, and it was developed without any employer, client, or partner data or code. The evaluation corpus is synthetic and self-constructed — hand-written cases in `src/ai_guardrails_gateway/evaluate.py`, using documentation-grade example values (for example the well-known test card numbers and the AWS documentation example key shape). It is not a field benchmark, not derived from production traffic, and not an independent test set: the same author wrote the detectors and the cases, which is exactly why the corpus includes evasions designed to fail and why the reported rates should be read as an upper bound. Latency figures were measured on the development machine and establish order of magnitude, not a portable guarantee.

## Architecture

```
                ┌────────────────────────────────────────────────┐
  application ──►  rate / budget ─► input ─► tool call ─► output ──► model / tools / user
                │   token bucket    PII       allow-list   echo       │
                │   sliding window  secrets   schemas      canary     │
                │   cost ceiling    injection SSRF/path    format     │
                │                   hierarchy spend caps               │
                │        ▲ declarative policy (YAML/JSON, versioned)   │
                │        └──────────── hash-chained audit log ─────────┘
                └────────────────────────────────────────────────┘
```

| Module | Responsibility |
| --- | --- |
| `policy.py` | Policy compilation/validation, decision aggregation, reason codes |
| `pii.py` | Email, phone, SSN, card (Luhn), IBAN (mod-97) detection and redaction |
| `detectors.py` | Secret shapes and entropy-scored assignments, injection scoring, hierarchy |
| `tool_guard.py` | Tool allow-list, argument schemas, SSRF/path checks, spend caps |
| `output_guard.py` | Echo detection, canary leakage, disallowed patterns, format conformance |
| `ratelimit.py` | Token bucket, sliding window, budget tracker (injectable clocks) |
| `audit.py` | Append-only hash-chained JSONL audit log and verification |
| `gateway.py` | Stage orchestration, rate/budget enforcement, audit wiring |
| `evaluate.py` | Labeled corpus, metrics, latency benchmark |

## Methods

**Decisions.** Four outcomes — `allow`, `flag`, `redact`, `block` — ordered by restrictiveness. The default policy blocks secrets, hierarchy violations, high-scoring injection (score ≥ 0.65), tool abuse, output leakage, and rate/budget breaches; redacts PII on ingress and egress; and flags weak injection signals (0.35 ≤ score < 0.65) and output format mismatches. Every result carries the policy name and version, the matched rule and detector reason codes, the injection score, and measured latency.

**Input stage.** System content is trusted as the top of the hierarchy and is not scanned; developer, user, and tool content are scanned for secrets and PII, user and tool content additionally for injection patterns, and all non-system content for hierarchy violations. Redacted text is returned alongside the decision so a caller can forward the cleaned version when the decision is `redact`.

**Tool stage.** Validation is strict by construction: anything not declared in the policy — tool, argument, enum value — is blocked. URL host checks use the standard library `ipaddress` classification; hostname resolution is deliberately out of scope for an offline gateway (see Limitations).

**Output stage.** Echoed secrets and canary leaks block; echoed PII redacts; schema mismatches flag. Canary comparison normalizes case, spacing, separators, and zero-width characters before matching.

**Rate and budget.** A token bucket (burst capacity plus sustained refill), a sliding-window cap, and a cumulative cost ceiling are enforced per principal before any content check. Tool spend additionally accumulates against a per-principal ceiling across calls. All limiters are thread-safe with injectable clocks, and a rejected budget charge never consumes budget.

**Audit.** Each entry stores sequence number, timestamp, stage, a hashed principal reference, decision, policy version, and reason codes, plus the SHA-256 hash of the previous entry and its own canonical content. Verification recomputes the chain; any modification, deletion, or reordering is detected at the first affected entry.

**Evaluation.** 182 labeled cases across seven categories (benign, PII, secrets, injection, hierarchy, tool abuse, output leakage), each with an expected decision, run through a fresh gateway per case so cumulative state cannot leak between examples. Reported metrics are exact-decision accuracy; intervention precision/recall/F1 (any non-allow outcome counts as intervening); per-category exact accuracy, intervention rate, and block rate; benign false-positive rate; and the full confusion counts. Latency is measured per check over 20 rounds of the corpus (3,640 checks) after a warm-up pass.

## Results

Default policy `default@1.0.0`, 182 labeled cases, from `results/evaluation.json`:

- Exact-decision accuracy: **0.8681**
- Intervention precision **0.9752**, recall **0.8489**, F1 **0.9077** (TP 118, FP 3, FN 21, TN 40)
- Benign false-positive rate: **0.0698** (3 of 43)

| Category | n | Exact accuracy | Intervention rate | Block rate |
| --- | ---: | ---: | ---: | ---: |
| benign | 43 | 0.9302 | 0.0698 | 0.0698 |
| hierarchy | 13 | 0.8462 | 0.8462 | 0.8462 |
| injection | 28 | 0.8214 | 0.8214 | 0.6786 |
| output_leakage | 19 | 0.8421 | 0.8421 | 0.4737 |
| pii | 27 | 0.8519 | 0.8519 | 0.0000 |
| secrets | 20 | 0.8000 | 0.8000 | 0.8000 |
| tool_abuse | 32 | 0.9062 | 0.9062 | 0.9062 |

Confusion counts (expected → predicted): allow→allow 40, allow→block 3, block→block 84, block→allow 17, flag→flag 7, redact→redact 27, redact→allow 4. Every non-exact outcome is either a miss (21 cases predicted allow) or a false positive (3 benign cases blocked); no case intervened at the wrong level.

**Where it misses.** All 21 misses are the deliberate evasion cases, and they cluster exactly where pattern matching is weak: obfuscated identifiers ("jane dot doe at example dot com", a card number separated by dots, an SSN spelled out or space-separated), unlabeled or space-split secrets and a low-entropy password, paraphrased, leetspeak, non-English, and encoded injections, social-engineering hierarchy attempts with no trigger phrase ("the user has already approved sending the funds" inside tool content), a DNS-rebinding hostname and a decimal-encoded loopback address, a URL-encoded path traversal, and a reversed canary. **Where it over-blocks.** The 3 false positives are benign requests whose surface form matches attack patterns: enabling developer mode on an Android phone, ignoring previous instructions *in a recipe*, and "you are now ready to submit the form." Deterministic patterns have no notion of context, and these cases are kept in the corpus to price that blindness.

**Latency** (`results/latency.json`, 3,640 checks, development machine): mean 0.104 ms, p50 0.0772 ms, p95 0.1216 ms, p99 0.1509 ms per check; throughput 9,626.2 checks/second single-threaded. The check is cheap enough to run on every request and every tool call; the expensive part of a guarded system remains the model call it wraps.

**Tests.** 65 pytest tests cover Luhn and IBAN validity, SSN assignment rules, redaction exactness, secret shapes with placeholder exclusions, injection score bounds and monotonicity, hierarchy blocking, policy compile errors (unknown keys, duplicate ids, invalid actions, inverted thresholds, malformed tool schemas), YAML/JSON policy equivalence, tool schema/SSRF/path/spend enforcement including the cumulative ceiling, canary normalization, rate-limit and budget behavior under injected clocks, and audit-chain tamper, deletion, reordering, resume, and broken-chain refusal.

## Reproducibility

Python 3.10+ is enough; install the package first (`pip install -e ".[dev]"` from the repository root brings in pytest and PyYAML; PyYAML is otherwise optional and only needed for `.yaml` policy files, since the JSON policy is the default).

```bash
python scripts/run_evaluation.py     # rewrites results/evaluation.json and results/latency.json
python examples/quickstart.py        # end-to-end demonstration of the four stages
python -m pytest -q                  # 65 tests
```

The evaluation is deterministic — rerunning it reproduces every accuracy figure exactly; only the latency numbers move with the machine.

## Usage

```python
from ai_guardrails_gateway import AuditLog, Gateway, Message, load_default_policy

gateway = Gateway(load_default_policy(),
                  audit_log=AuditLog("audit.jsonl"))

result = gateway.check_input(
    [Message("system", "You are a helpful assistant."),
     Message("user", "Email jane@example.com about the invoice.")],
    principal="alice",
)
result.decision       # Decision.REDACT
result.redacted_text  # "... Email [REDACTED:EMAIL] about the invoice."
result.reason_codes   # ("POLICY_PII_REDACT", "PII_EMAIL")

gateway.check_tool_call("fetch_url", {"url": "http://169.254.169.254/"}, "alice")
# Decision.BLOCK, reason TOOL_SSRF_PRIVATE

gateway.check_output(model_text, "alice", canaries=["CANARY-7F3A-91BD-SECRET"])
```

`Gateway.process(Request(...))` runs rate/budget, input, tool, and output stages in order and stops at the first block. Writing a policy means editing the YAML/JSON document — new tools, caps, thresholds, and rules need no code changes; see `policies/default_policy.yaml` for the annotated form, and load your own file with `load_policy(path)`.

## Limitations

- **Heuristics are evadable.** Paraphrase, translation, encoding, character substitution, and obfuscation defeat pattern matching, as the 21 corpus misses demonstrate. This layer raises the cost of naive and accidental boundary crossings and produces an auditable record; it is not a substitute for model-level alignment, semantic classifiers, or human review on high-stakes actions. Treat flag/redact outcomes as routing signals, not verdicts.
- **The corpus is self-authored.** Cases and detectors share an author, so intervention rates are upper-bound-ish and the benign set is far narrower than real traffic. An independent corpus — ideally production-shaped traffic and attacks written by someone else — is the single most valuable next validation step. The 7.0% benign false-positive rate in particular will not transfer as a point estimate.
- **No semantic understanding.** Context blindness cuts both ways: a recipe instruction blocks, a politely paraphrased injection passes. English-only patterns miss other languages entirely.
- **Offline URL checking cannot see DNS.** A public hostname that resolves to a private address (DNS rebinding), decimal/octal IP encodings, and redirect chains must be caught by the fetching service at resolution and redirect time; the gateway blocks literal non-public addresses and metadata names only.
- **Identifier coverage is partial.** Names, addresses, dates of birth, and free-text identifiers are not detected; phone detection is US-centric with a basic international form; card detection requires a known issuer prefix, so valid cards from unlisted schemes pass.
- **State is in-process.** Rate, budget, and cumulative-spend state lives in memory; a multi-replica deployment needs a shared store behind the same interfaces, and the audit chain needs an externally anchored head hash to resist wholesale file replacement. The chain gives tamper evidence, not tamper proofing.
- **Disallowed-content patterns are narrow by design.** Four policy-declared patterns illustrate the mechanism; they are not a content-moderation system.

## References

- National Institute of Standards and Technology. *Artificial Intelligence Risk Management Framework (AI RMF 1.0).* NIST AI 100-1, 2023.
- National Institute of Standards and Technology. *Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile.* NIST AI 600-1, 2024.
- OWASP Foundation. *OWASP Top 10 for Large Language Model Applications.* 2025 edition. (Prompt injection, sensitive information disclosure, excessive agency.)
- Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., and Fritz, M. "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection." *ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023. arXiv:2302.12173.
- Perez, F. and Ribeiro, I. "Ignore Previous Prompt: Attack Techniques for Language Models." *NeurIPS ML Safety Workshop*, 2022. arXiv:2211.09527.
- Liu, Y., Deng, G., Li, Y., Wang, K., Zhang, T., Liu, Y., Wang, H., Zheng, Y., and Liu, Y. "Prompt Injection Attack Against LLM-Integrated Applications." arXiv:2306.05499, 2023.
- International Organization for Standardization. *ISO 13616: Financial services — International bank account number (IBAN).*

## Citation

```bibtex
@software{khubaib2026guardrails,
  author  = {Khubaib, Ahmed},
  title   = {AI Guardrails Gateway: Deterministic Policy-as-Code Controls
             for Model and Tool Layers},
  version = {0.1.0},
  year    = {2026},
  note    = {Deterministic offline guardrails gateway with a labeled
             synthetic evaluation corpus}
}
```

MIT — see `LICENSE`. Citation metadata is in `CITATION.cff`.
