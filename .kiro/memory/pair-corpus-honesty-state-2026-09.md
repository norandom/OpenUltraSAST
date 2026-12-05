---
name: pair-corpus-honesty-state-2026-09
description: "Where the pair-corpus-honesty spec stands (Sept 2026), how it was reviewed/committed, and the maintainer-only pointer-pair workflow"
metadata: 
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-05T08:28:49.749Z
---

Spec `.kiro/specs/pair-corpus-honesty` was implemented 2026-09-04/05 through eleven independent kiro-review rounds (RED-first tests, reviewer subagent per task group, one commit per task with selective `git add`). All tasks committed on `main` as fourteen unpushed commits after 0116f9b (071dea4..8c6598b); 8.4 approved in round 11, spec marked completed 2026-09-05. Round 12 found a contiguous Google API key literal in tests/test_pair_harvest.py (push protection would reject it); the series was rewritten in place with a scripted `git rebase -x` so no commit carries it, and the redaction test assembles its example key at runtime. Never put contiguous key-shaped literals in tests here.

Baselines the roadmap carries: sast 4/11, vibe-py 13/35 (Youden +0.371), vfc-js 5/17, vfc 0/176, agent-vfc 0/29 (title tier). With `--pointers`: vibe-py agent profile 0/80, agent-vfc 1/59.

**Why:** the user wants the Kiro process followed strictly (reviewer verdicts, verify-completion, per-task commits) and detection raised without scaling regex; the corpus is the measuring stick for the engine specs that follow (corpus-seeded-mechanisms, reachability-flow-model, both unapproved in `.kiro/specs`).

**How to apply:** pointer pairs never run in tests/CI: `pairs --slice X --pointers` or `OPENULTRASAST_PAIRS_NETWORK=1` harvests into `OPENULTRASAST_PAIR_CACHE` (default `~/.cache/openultrasast/pairs`). Rebuild recipes with `vibe-py/build_recipes.py --pointers` (needs Real-Vuln ground truth + a `gh api` license map) and `agent-vfc/build_recipes.py --from <search.jsonl> --pointers --cache <dir>`. Open escalations for the owner: vibe-py vendored rows are human-only (agent rows are pointers), agent-vfc `title` rows await a human `reviewer`. Related: [[overlay-gaps-diagnosis-2026-09]], [[openultrasast-detection-goal]].
