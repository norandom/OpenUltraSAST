---
name: overlay-gaps-diagnosis-2026-09
description: "2026-09-04 diagnosis of why sast (4/11) and vfc (0/176) pair slices score low — walker gaps, scorer blind spots, corpus defects — and the agreed evolutionary order"
metadata: 
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-04T15:09:05.208Z
---

State on 2026-09-04 (extra-on): sast 5/11 recall, 4/11 pair-correct, Youden +27%;
vfc 6/176 recall, 0 pair-correct, Youden −14%. Overlay column == inventory column
on vfc because C facts have no memcpy/malloc/deref sink, so every C finding is
`flow_incomplete` and pairs.py falls back to inventory.

**Verified engine gaps (semantic/cst.py, taint.py):**
- C `init_declarator` is not an assign kind → `int n = x;` never binds (Heartbleed IR has 0 useful binds).
- Field stores (`s->x = 0`) bind the base name `s` → clobbers param taint.
- `_CONST` lacks `number_literal` (C), `decimal_integer_literal`/`null_literal` (Java).
- Python via tree-sitter regresses vs stdlib ast: f-string `string` node counts as constant, augmented assign drops self-dependency, kwargs counted as positional. python-ast path is dead code when the extra is installed.
- Params are ALREADY unconditional taint sources (taint.py `_analyze_function`) → this is why Juliet strcpy and OWASP Java false twins (SeparateClassRequest) leak. Do not add "params as sources"; make it regime-specific.
- `SinkFact.weak_literals` and `format_arg` are loaded but never consulted → `hashlib.new('md5')` demotes as constant.
- No Guard/Use IR records → NULL/bounds checks cannot be sanitizers.

**Scorer/corpus blind spots (pairs.py, benchmarks/pairs):**
- Overlay scorer counts only `promote`; `coverage` with flow is ignored (java-sqli vuln is already found as coverage).
- vfc labels: 129/176 `sink="unknown"`, only 4 rule_ids, CWE-119 catch-all → matching by CWE string alone.
- 25 curl pairs (50 files) are `parse_failed`: harvest starts mid-comment, plus `#if`-split else-if chains.
- juliet-c-cwe121-strcpy vuln/fixed bodies are byte-identical (buffer decls lost); full file sits next to it.
- owasp-java-hash needs benchmark.properties (OWASP true via property) → not intra-file achievable.
- OWASP labels verified upstream: 74/99/54/165/8/3/7 true; 73/11/55/350/52/9/90 false.

**Fix census on vfc fixes:** 61 add NULL tests, 73 add comparison guards, 62 add return/goto, 71 are ≤4-line diffs. Realistic guard-aware ceiling ≈ 25–35% recall, positive Youden.

**Specs written 2026-09-04:** `.kiro/specs/pair-corpus-honesty/` (brief, requirements, research, design, tasks; approvals NOT yet given, ready_for_implementation false) supersedes `real-world-vfc-slice` (closed, spec.json `superseded_by`). Also written: `.kiro/specs/reachability-flow-model/` (call graph over FunctionIR, composed taint summaries, path records, hunter `path_context` + hunter-to-sandbox eligibility, closed-kind fact oracle → candidate facts → `facts` improve lever under per-profile gate, fix points as dominators). Roadmap order: pair-corpus-honesty → reachability-flow-model → overlay-ir-completeness → guard-dominance-regime (last two not yet written). Direction agreed: detection logic ≈16% of source; recall on real code = model with tools + proof, precision = static; stop adding harness plumbing until the detector exists. Corpora chosen: Real-Vuln-Benchmark (vibe-py, Apache-2.0, 40 LLM + 26 human Python web repos, FP traps), SecBench.js (vfc-js, no license → harvest upstream only), agent-trailer GitHub commits (agent-vfc), BaxBench deferred to deep mode. Classification: provenance (human|agent|mixed|synthetic) gates the improve loop per holdout profile; mechanism vocabulary reports. No LLM classifier.

**Implementation 2026-09-04 (pair-corpus-honesty, tasks 1.1–6.3 done, 7.x pending review):** scorer rewrite (coverage counted, function match, weak_label, per_profile/per_mechanism/achievable/loss, hunter scorer, candidate-ruleset threading), `OverlayRecord.function`, `provenance.py` + manifest, evolve per-profile holdout clause + CLI flags, shared `benchmarks/pairs/harvest.py` (modes name/line_range/hunk/enclosing) + `catalog_gen.py`, `mechanisms.toml`, new slices vibe-py (35, human only: Real-Vuln LLM repos have NO license), vfc-js (32), agent-vfc (36, reviewer pending). Post-scorer numbers: sast 4/11 (achievable 4/10), vfc 0/176 (36 parse-failed files), vibe-py 13/35 Youden +0.37, vfc-js 5/32, agent-vfc 0/36. Full suite 440 passed; extra-free 437. DeepSeek/OpenAI-compatible hunter endpoint via OPENROUTER_BASE_URL documented in .env.example; HarnessX-preferring client resolver added (offline-untested). User asked to follow the Kiro process: reviewer subagent + verify-completion + selective commits per task.

**2026-09-05 status:** Kiro review rounds 1–3 on pair-corpus-honesty: groups 1,3,4,6 APPROVED; groups 2 (scorer) and 5 (slices) REJECTED three times → kiro-debug agent dispatched. Root issues: scorer ranges use raw tree-sitter names (arrow fn = first param, methods = `<anon>`) while catalog labels use declarator names; vfc-js labels must follow `sink_location`, not the first diff hunk; vfc-js rows need `sink`. Spec amended (Req 9 review tiers, Req 10 pointer slices; tasks 8.x) and new spec `.kiro/specs/corpus-seeded-mechanisms/` written (unapproved). Roadmap order: pair-corpus-honesty → corpus-seeded-mechanisms → reachability-flow-model → overlay-ir-completeness → guard-dominance-regime. Nothing committed yet; planned bisectable commit order: harvest lib → excerpt hygiene → slice data → scorer/schema code → spec docs. User wants per-task commits with explicit staging.

**Agreed order (advice given 2026-09-04):** (0) corpus+scorer honesty, (1) walker completeness + Python parity test, (2) injection facts: container/transformer taint, weak literals, params-off, (3) C guard-dominance regime spec, (4) Youden stays off the gate. See [[openultrasast-detection-goal]], [[harnessx-rulesets-spec]].
