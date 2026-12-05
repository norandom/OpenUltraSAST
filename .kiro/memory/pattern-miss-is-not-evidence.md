---
name: pattern-miss-is-not-evidence
description: "2026-10-13 maintainer rule: never dismiss, filter, demote or gate a finding because Semgrep (or any pattern engine) did not find it; a match is positive evidence, a miss is no evidence."
metadata:
  type: feedback
---

Maintainer, 2026-10-13: "what does not work is that we dismiss things just because semgrep cannot find the bug. if
semgrep was enough we'd use it."

**Why:** the hunter exists because pattern engines miss most of these bugs (pilot: hook 0/12, hunter 6/12). Using a
pattern engine's silence as a negative signal would throw away exactly what the LLM tier is for.

**How to apply:** Semgrep/quick-rule/engine matches may be feature columns ("matched here, rule X") and comparison
arms; never record "no match" as a feature, never filter/demote/down-weight/gate a suspicion on it, never let an
acceptance rule count it. Semgrep may at most replace the regex quick tier (same job). Recorded in
.kiro/specs/hunter-learning-loop/design.md and .kiro/breadth.toml. Related: [[hunter-learning-loop-direction]].
