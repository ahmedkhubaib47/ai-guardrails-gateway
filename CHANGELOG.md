# Changelog

All notable changes to this project are documented here. Dates are the
actual dates of the work.

## [0.1.0] - 2026-12-27

Initial release.

- Declarative JSON/YAML policy engine with schema validation, semantic
  versioning, and priority-ordered allow/flag/redact/block rules with
  reason codes.
- Input guardrails: PII detection and redaction (email, phone, SSN with
  assignment-rule checks, payment cards with Luhn and issuer checks,
  IBAN with mod-97), secret detection (cloud and repository token shapes,
  private keys, bearer tokens, credential assignments with entropy
  scoring), deterministic prompt-injection pattern scoring, and
  instruction-hierarchy enforcement across system/developer/user/tool
  content.
- Tool-call guardrails: allow-list, per-tool argument schemas (types,
  ranges, enums, patterns, required fields), SSRF and path restrictions,
  per-call and cumulative spend caps.
- Output guardrails: PII/secret echo detection, canary-token leakage
  with normalization, disallowed-content patterns, JSON format/schema
  conformance.
- Per-principal token-bucket and sliding-window rate limits and a cost
  budget tracker, all with injectable clocks.
- Append-only JSONL audit log with a SHA-256 hash chain and tamper
  verification.
- Labeled synthetic evaluation corpus (182 cases across seven
  categories, including deliberate evasion and tricky-benign cases),
  one-command reproduction script, and measured latency benchmark.
