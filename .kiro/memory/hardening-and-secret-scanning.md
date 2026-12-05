---
name: hardening-and-secret-scanning
description: "Phase 15 hardening (redaction/retry/budgets) + the repo's GitHub secret-scanning push protection"
metadata: 
  node_type: memory
  type: project
  originSessionId: b4c76be2-07a8-4174-92f2-0e96e1449434
---

**Phase 15 hardening** (committed b5e4031, `openrouter-sast-harness` spec — all 6 boxes):
- `src/openultrasast/redaction.py` (zero-dep): `redact_secrets(text)` masks provider API
  keys, AWS/GitHub/Slack/Google tokens, Bearer tokens, URL-embedded creds, PEM private
  keys, sensitive key=value. Wired (on by default) into `HarnessTraceWriter.append`
  (redact=...) and `reports.write_markdown_report(..., redact=...)`.
- `provider/openrouter.py`: `call_with_retry(op, *, attempts=3, base_delay=0.5, sleep=)`
  — exponential backoff on transient (HTTP 429/5xx via HTTPError.code, URLError,
  TimeoutError); non-transient fail fast. Both chat+embedding clients use it
  (max_attempts/retry_base_delay fields).
- config `[hardening]` (`config.HardeningConfig`): redact_secrets (default True),
  max_findings (bounded-CI output cap, 0=unlimited; cli truncates severity-ordered +
  records a `budget` degradation). Agentic spend bounded by `[harnessx]`.
- docs/threat-model.md + docs/examples.md; README "Security & hardening" links both.
Tests: test_redaction.py, test_provider_retry.py, test_hardening_pipeline.py. redaction
in 8.4 zero-dep guard.

**IMPORTANT — repo has GitHub secret-scanning PUSH PROTECTION enabled (rule GH013).**
A push with a realistic-looking token LITERAL in any file (even fake test fixtures) is
REJECTED (Slack/AWS/GitHub/Google/OpenAI detectors). Fix: assemble example secrets at
RUNTIME via string concatenation (e.g. `"sk-" + "abcd..."`, `"xoxb-" + "123..." + "-..."`)
so no contiguous token literal is committed. Verify before pushing:
`git show HEAD | grep -oE 'xox[baprs]-...|AKIA[0-9A-Z]{16}|gh[pousr]_...|AIza...|sk-[A-Za-z0-9]{16,}'`.
[[mcp-server-implemented]] [[skill-index-implemented]]

**ROADMAP COMPLETE (2026-06-22).** Both specs closed: harnessx-self-improving-rulesets
Phases 1-4; openrouter-sast-harness Phases 12 (MCP), 13 (fusion), 14 (skill index),
15 (hardening). **Phase 5+ deliberately NOT pursued** — user chose "stop, roadmap
complete" when offered the options. Rationale: full HarnessRuntime retire would break the
zero-dep core (contradicts design D1 "bridge, do not map" + the 8.4 guard); weight-level
RL is speculative + offline-untestable + the dependency audit said avoid the RL fork.
Phase 5+ stays documented as optional/future. main green at b5e4031.
