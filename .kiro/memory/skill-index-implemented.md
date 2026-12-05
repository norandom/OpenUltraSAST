---
name: skill-index-implemented
description: Trail of Bits skill index + router (Phase 14) — skills.py, routing logic, consumers
metadata:
  type: project
---

**Trail of Bits skill index + router** (committed 3fd0057, Phase 14 of the
`openrouter-sast-harness` spec). Replaced the hardcoded name-only stub in
hunter.select_skill_snippets.

`src/openultrasast/skills.py` (zero-dep):
- `SkillDescriptor(id,title,summary,checklist,languages,tags,vulnerability_classes,stages)`.
  `SKILL_INVENTORY` = ~22 ToB skills (c-review, address-sanitizer, libfuzzer,
  harness-writing, fuzzing-dictionary/obstacles, atheris, property-based-testing,
  constant-time-analysis, wycheproof, vector-forge, zeroize-audit, cargo-fuzz,
  sarif-parsing, semgrep[-rule-creator/-variant-creator], codeql, differential-review,
  graph-evolution, sharp-edges, insecure-defaults). STAGES=(map,hunt,verify,fix).
  TAG_TO_VULN maps tags→vuln classes.
- `route_skills(*, language, tags, vulnerability_classes, stage, max_snippets)`: filter
  on language/stage mismatch; score = 2*vuln + 1*tag + 1*stage; LANGUAGE-ONLY MATCH
  NEVER SELECTS (signal must be ≥1); rank = signal + (3 if language match); sort
  (-score, id). `route_skills_for_target` derives vuln from tags. `route_skill_ids`.
  `select_skill_context(target, stage, budget_chars, max_snippets)` packs checklists
  capped at budget_chars. `skill_chunks()` → `skills` retrieval namespace (index.chunk_text_namespace).
- Consumers: hunter.select_skill_snippets delegates to route_skill_ids (kept the
  C-memory→address-sanitizer/harness-writing and crypto+auth→constant-time/sharp-edges
  test expectations); hunter_harness._describe feeds budget-capped skill context (uses
  task.budget.skill_budget_chars) into the HarnessX hunter prompt.
Tests: tests/test_skills.py (9). In 8.4 zero-dep guard. [[mcp-server-implemented]] [[fusion-implemented]]
