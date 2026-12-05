---
name: codebase-breadth-and-pathfinder
description: "2026-10-13 maintainer concern: codebase LOC growth ('very concerned about the code base'); diagnosis = breadth not rot (fossil: 14 clones, 13 dead lines; src 60k, tests 54k, 59k of 60k src lines touched Sep-Oct; each spec added a package, nothing retired). Pathfinder map + duplication report + unified proposal in PATHFINDER-2026-10-13/ (d2010d0); breadth ledger .kiro/breadth.toml. Cut/unify order P0-P6 in 04-handoff-prompts.md."
metadata:
  type: project
---

Maintainer 2026-10-13: "very concerned about the code base tbh. I have not found a way to clean here. do you have
some skills to org the code to avoid loc growth". Chosen: map first (pathfinder), then gates. The user also
pasted a breadth-tracking idea (one file listing every spec/capability with status active/parked/retiring, owner
module, the deletion that closes it; a gate failing on new tasks-generated specs or new subpackages without an
entry; weekly "open fronts" number). Drafted as `.kiro/breadth.toml` (22 specs: 6 active, 6 done, 4 parked,
5 retiring, 1 review; 15 capabilities). Gate script not yet written.

**Why it grows:** not dead code. Five jobs done in several places: LLM client+cost (7 client types, 2 resolvers,
4 cost paths; list-vs-dict usage mismatch caused the hunter_arm shim), enclosing function/callers (semantic/
functions.py `<module>` vs plane/tasks/repo_facts.py `<global>`, two caller indexes, grep), quick-rule pipeline
(9 copies with different rulesets/floors), sandbox verdicts (bwrap search vs docker regress, two vocabularies,
neither emits Rung.EXECUTION_CONFIRMED), scan results (findings.json written 6x; scoring+verification run
BEFORE MAP so model/overlay/hunter findings are never scored or verified). Off every active line: improve/,
regress/, HarnessX-era plane modules (engine_alerts, harvest, workspaces, generate, receiver mode), skills.py+
index.py, model/audit.py, 4 never-enabled hunter tools.

**Also found:** the shipped push hook can never admit a finding (eligibility.json has no enabled capability;
admission structurally empty; engine hits only advisory). Hunter tier plugs in at push/runner.py:428-447;
what a candidate must carry is in 01-flowcharts/U3-pre-push.md.

**How to apply:** before adding a package or module, check breadth.toml and the proposal; proposed order
P0 cuts → P1 source.py (the annotation producer for hunter-learning-loop R3) → P2 one client/meter → P3
quick pipeline + ExecutionBudget methods → P4 scan assembly (fix score-before-MAP) → P5 sandbox verdict on
the ladder → P6 plane trim. Prefer deletion over abstraction; no flags keeping both paths. Expected: src 60k →
~55k, tests 54k → ~45k. Related: [[hunter-learning-loop-direction]], [[valid-detection-benchmark]],
[[release-working-principles]].
