# Security

This gateway is a policy layer, not a security boundary on its own.
A bypass in a detector or a rule that fails open is still worth
reporting privately: email ahmedkhubaibss34@gmail.com with the policy
document, the input that got through (synthetic values only, never
real secrets or personal data), and the action you expected.

Findings are designed never to carry raw matched values. If you find
a path where a secret or PII value ends up in a finding, the audit
log, or an error message, say so plainly in the subject line — that
class of bug gets fixed first.

Please give me a reasonable window to patch before publishing.
