---
name: kiro-tooling-is-maintainer-only
description: "The kiro-* OpenCode skills and AGENTS.md are the maintainer's personal SDLC tooling, not user-facing features of OpenUltraSAST"
metadata: 
  node_type: memory
  type: feedback
  originSessionId: b4c76be2-07a8-4174-92f2-0e96e1449434
---

The `.opencode/skills/kiro-*` skills and `AGENTS.md` in the OpenUltraSAST repo
are the maintainer's (Marius's) personal spec-driven-development tooling. They
have nothing to do with end users of OpenUltraSAST.

**Why:** Marius corrected the README after I listed `kiro-*` and
`openultrasast-kiro-impl` as part of "using OpenUltraSAST." Users drive the
harness from the command line — either the `ousast` CLI directly, or OpenCode
invoked on the repo, which runs the harness via the user-facing skills
`openultrasast-scan`, `openultrasast-triage`, `openultrasast-fix-audit`.

**How to apply:** In user-facing docs/README, only document the `openultrasast-*`
scan/triage/fix-audit skills and the `ousast` CLI. Keep `kiro-*` and AGENTS.md
out of user docs (a one-line "maintainer-only, ignore" note is fine). OpenCode is
the agent that steers the HarnessX self-improving loop today (reads
verifier/benchmark signals, applies scoped calibration via triage, re-runs the
gate); fully-automatic in-pipeline feedback is still roadmap. See
[[openultrasast-detection-goal]].

**2026-10-02 skills state:** project skills moved `.opencode/skills` -> `.agents/skills` (plural; OpenCode's fixed search paths are .opencode/skills, .claude/skills, .agents/skills). Review of all 20: 9 of 17 kiro-* used in spec history; spec-quick/spec-batch unused (remove); validate-gap/validate-design overlap spec-design; steering-custom overlaps steering; 11 skills load steering names product/tech/structure that don't exist here (overview/roadmap/safety-net do). openultrasast-scan/triage/fix-audit reference retired evidence levels (root_cause_explained, crash_reproduced, patch_validated), the LLM verifier/fusion/patcher. None of the 20 knows the plane, budgets, memory, experiments or the no-hand-tuning rule -> a shared ax-workflow note is the fix. Maintainer approved applying the review.
