---
name: engine-arm-fixed-overhead-wall
description: "CORRECTED 10-12 on a clean host: the engine arm's 'query=0 wall' was HOST CONTENTION, not an intrinsic floor. Clean host runs dataflow (selected 356). Graph-load is cheap (~35s incl importCpg); the real barrier is taint.sc's ~160s per-batch flow work. Lever = change-scope the family/file set, not session/preload."
metadata:
  node_type: memory
  type: project
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-12T08:37:01.284Z
---

**CORRECTED 2026-10-12 (E1/E2 on a CLEAN host).** The earlier reading — "~200 s intrinsic fixed overhead, a
300 s budget never reaches flow queries, query=0" — was measured while the slice-1 baseline replay contended for
the 7 GB host. It was **contention, not an intrinsic wall.**

Measured clean (bedrock-agentcore, 3-file change, 300 s budget, head side), four runs:
- contended (prior): build 48–127, evidence 243.8, **query 0, selected 0**, 1365 deferred.
- disposable (shipped, clean): build 27.9, evidence 225.1, dominance 34.8, **query 34.8, selected 356**, 1009 deferred.
- warm session `OUSAST_ENGINE_SESSION=1` (clean): build 32.9, evidence 228.6, dominance 25.9, selected 356.
- session + graph preload (clean): build 30.4, evidence 223.2, dominance 32.5, selected 356.

Findings:
1. **On a clean host the shipped (disposable) engine runs dataflow** — `query` 0→~35 s, `selected` 0→356 regions,
   dominance flow queries complete. First analysis the engine arm has produced on this change.
2. **The evidence/taint batch (~225 s) is INVARIANT to session and preload** (225/229/223). Not graph I/O.
3. **Graph-load is cheap, NOT the wall.** `dominance` is a full cold query *including* `importCpg` and costs ~35 s.
   The ~160 s fixed is inside `taint.sc`'s own per-batch flow work (seed/sink memo fill over the distinct
   `(family, file)` combinations it walks), paid lazily on the first pairs — independent of pair count. This
   **retracts** the old claim that the ~150 s was "JVM-start + graph-load + census."
4. **Warm session is not the lever.** It starts fine clean (the contended `session_startup_timeout` was
   contention-only) but amortises nothing here: dominance is already cheap disposable, and evidence is one batch call.
5. **Barrier restated:** `build(~30) + evidence(~225) ≈ 255 s` of 300 s → 1009/1365 regions defer
   (`deadline_exhausted`), only 356 analysed. Lever = **reduce the taint batch's work** (change-scope the
   family/file set `taint.sc` walks), NOT session/preload/bigger-JVM. The parked branch
   `engine-change-scoped-evidence-pass` is **relevant after all on a clean host**, IF it scopes the family/file set
   (not merely the pair list); replace its adaptive portioning with a fixed cap (cost is per-batch-fixed, not per-pair).
6. Side note: the `base`-side CPG build failed intermittently (`cpg_build_failed`); the `head` side was fine.

**ENGINE-ON PILOT (10-12, clean host, 5 public pool repos, vuln change, 300 s): regex 1/5, engine 0/5.** The
engine added NO catches over the regex floor. Budget hypothesis **REFUTED**: banks/graphiti/socketio finished the
queue (deferred=0) and still emitted no finding. **CORRECTED diagnosis** (inspected `head.findings`, not ranker
evidence): the engine produced **ZERO vuln-family findings** (path/injection/deser) on all 5 — actual findings were
only config_secrets (banks 1, socketio 2), launch-editor/graphiti/bedrock 0. The taint tier traced **no source→sink
flow** for the vuln families (`taint_evidence_not_applicable`; banks found the sink but no source). The tier1/score2.0
"sink" I first cited was the RANKER's static candidate, NOT a taint finding — I misread it (instrument rule caught
it before building the wrong fix). So `ambiguous_line_correspondence` is a **downstream red herring** here (nothing
to anchor), and **Option A (region-level witness fallback) was refuted before implementation**. The **LLM tier was
DISABLED** (model_calls=0, cost 0) — the arm that adjudicates what static dataflow can't never ran.

**ROOT CAUSE of engine 0/5 (verified):** the pilot repos are LIBRARIES whose untrusted input is public-API
PARAMETERS, not HTTP requests. Python taint sources (`ruleset/semantic/python.toml`) are web/CLI only (Flask/Django
request.*, sys.argv, input(). The param-as-source mode `_parameters_are_input` (scan.py) fires ONLY for entry points
(`entry_kind!="function"`); pilot vuln regions are `entry:false` so params are deliberately NOT sources — because
treating all function params as sources caused a flood of false SQL-injections on WordPress/PMPro (documented in the
docstring). So the static engine CANNOT widen sources to library APIs without that FP explosion. banks path: sink
found, source_local/near=false.

**"#2 guided by #1" seam (10-12 directive "a mix of 2 and 1, 2 guided by 1 is key"):** #1 LLM adjudicates WHICH
library param is a trust boundary + names source→sink; #2 taint TRACES it to the sink = proof; feedback promotes
source shapes to guarded static facts.

**BANKS SIZING (10-12, budget approved, DeepSeek `deepseek-flash`): "2 guided by 1" VALIDATED as a mechanism.**
Cost ~$0.0002/call, ~1.1s (sub-cent/push). Model asked about `_load` (pool's SZZ-labelled site): false (correct —
not the sink). Model asked about the REAL sink `from_prompt_path`/`set()` line 44 (`path/f"{prompt.name}…"`;
write_text) WITH source context (prompt.name request-derived): **vulnerable=TRUE, correct catch.** So the LLM gives
the right verdict WHEN aimed at the real sink + source context. TWO blockers: (1) needs the **agentic hunter**
(explores callers for source context), NOT single-shot on the ranker's region — the real cost driver to size next;
(2) **CORPUS LABEL MISLOCATION** — banks label is head_lines [30,104,138-141]/function=_load but the real sink is
line 44, so even a correct finding wouldn't score, and the sink pre-exists in base → a change-scoped hook correctly
stays quiet (pool annotates this bias). **Part of pilot engine 0/5 is SZZ mislocation, not detection failure.**
GLM/abliteration fallback errors HTTP422 on `thinking` param (client fix needed; DeepSeek works).

**POOL-P1 LABEL AUDIT (10-12, LLM over all 49 PUBLIC vulns, $0.038): only 47% (23/49) of labels are SOUND**
(sink in changed lines AND change-introduced); 53% pre-exist in base (25) or sink outside changed lines (16) — a
change-scoped hook CORRECTLY stays quiet there. Systematic by family: injection 10/13 sound, but path 1/7,
output_encoding 1/8, config_secrets 1/4. **So record-07's floor (catch 3/92) is scored against a corpus ~half
unfair to a delta hook — honest denominator is the sound subset; floor needs recomputation on it.** Fair pilot
re-score: only bedrock + graphiti (injection) of the 5 are sound and the engine missed BOTH = the real detection
gaps. Artifact: `benchmarks/measurements/2026-10-12-pool-p1-label-audit/` (results.jsonl + NOTES). Caveat: audit is
itself an LLM judgement (validated vs manual banks); 5 sound verdicts <0.7 conf incl graphiti. Private 51/100
un-auditable (no code). NEXT: run agentic search-with-proof hunter on the 23 sound targets (start bedrock+graphiti),
size call count/cost, measure catch+false-alarm; recompute record-07 on sound subset. GEPA reflective-retry + GLM
cyber model are future-spec. [[corpus-defects-blocking-measurement]] [[learned-decisions-not-hand-tuning]]

**MODEL HUNTER on the 2 sound targets (10-12, `ousast scan --mode deep`, DeepSeek, 60-call bound): hunter 1/2 vs
static engine 0/2 — FIRST LLM catch the static tiers missed.** graphiti: HIT (falkordb_driver.py:207, tag
family:cypher-injection, rationale traces build_fulltext_query concatenating user input into Cypher at line 278,
location-matches) — static engine got 0 here. bedrock: MISS (12 suspicions on adjacent concerns — network-PUBLIC,
download_file — never named install_packages→pip command injection). Cost a non-issue: ~$0.007/repo, 64 calls for a
whole-repo deep scan. **Everything stopped at `suspicion`** (proof arm didn't elevate to corroborated/entailed/
execution_confirmed) — release-grade BLOCK needs PROVEN findings. **Prompt evolution is a CORE lever (maintainer):
DSPy** (GEPA/MIPRO, pluggable — evolving field); objective = learn WHAT HINTS/ANNOTATIONS steer the model to the
real sink (bedrock: install_packages→pip→cmd-injection), **sourced from the framework knowledge already shipped**
(ruleset/semantic/*.toml, frameworks.toml; zero new user annotation), LLM-proposed boundaries graduating into facts.
Next: measure proof arm lift (elevate graphiti suspicion→proven); DSPy hint loop + re-run bedrock; widen to 23 sound
targets for a rate; then change-scoped+proven run. Artifact: benchmarks/measurements/2026-10-12-hunter-sound-targets/. **Release read: NOT releasable on detection
— clean host, generous budget, LLM off, regex 1/5 engine 0/5.** Full write-up:
`.kiro/specs/engine-change-scoped-analysis/brief.md` (ENGINE-ON PILOT RESULTS). [[goal-is-unseen-repo-generalisation]]
[[reopen-a-zero-result]] [[search-with-proof-direction]] [[model-calling-was-broken-2026-09]]
