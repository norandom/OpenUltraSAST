---
name: harnessx-rulesets-spec
description: "The harnessx-self-improving-rulesets Kiro spec — what it covers, key decisions, and that it awaits approval"
metadata: 
  node_type: memory
  type: project
  originSessionId: b4c76be2-07a8-4174-92f2-0e96e1449434
---
**RETIRED 2026-09-30:** HarnessX was removed completely (spec harnessx-removal, implementation-complete; commits cbadc38, b9afb66, 800204d, f4bd984). The self-improving cycle now takes proposals from the plane memory layer (`ousast improve --memory`). This note is history only. See [[target-architecture-ax-plane]].


`.kiro/specs/harnessx-self-improving-rulesets/` is the approved plan to evolve
OpenUltraSAST's architecture (spec.json phase `implementation`, all approvals
true). **Phase 1 implemented 2026-06-22** (commit ae365f6): zero-dep PolicyStore
(`policy/verycode.py`, vendored verycode CWE_Score.tsv) + ScoreModel
(`scoring/project_score.py`, 0-100 project score + two-condition gate) wired into
`_run_scan` (policy_load/policy_check/score stages, score.json + manifest score
block), CWE-120→121 buffer-rule remap, ScoreConfig. Tasks 1.1-2.4 checked off.
**Phase 2 implemented 2026-06-22** (commits 444d8c9 task3, 2d7ef48 task4): rules
externalized to `ruleset/<lang>/rules.toml` (no rule-local severity; severity from
policy), three-status volume control, ledger overlay (`rule_policy.json` via
load_ruleset; read/write_rule_ledger), per-rule benchmark signals + rule_policy_delta
recommendations, and the FP->reachability score knob. Detection byte-identical
(44/47=93.6%, FP 0%). Tasks 1.1-4.4 done.

**Phase 3 started 2026-06-22** (commit 6aa5a1b, task 5.1): dependency audit done.
HarnessX = 118 transitive pkgs from 30 mandatory deps, but every heavy backend
(docker/e2b/playwright/office-PDF) is LAZILY imported and gateway is a separate
dist → install-time not runtime cost; ~55-60 pkgs are dead weight for SAST.
DECISION: accept HarnessX as optional SHA-pinned extra `openultrasast[harnessx]`
(core stays zero-dep, lazy), with a specified vendored lean subset as fallback and
upstream dependency-extras as the preferred slimming path. See
`.kiro/specs/.../dependency-audit.md` + `blueprint-alignment.md`.

Blueprint reference: the user's **DocuHarnessX** (/home/mc/Source/DocuHarnessX,
Darwin-Agent/HarnessX direct git dep) is the proven blueprint. It realizes
"self-improving multi-agent" via an in-product LLM-judge firewall + the
claude-code/opencode Kiro steering loop, NOT MetaAgent.evolve (Train is future
there). OpenUltraSAST shares the spine (build_sast≈make_docgen, ModelConfig.agentic
in CLI, content-neutral processors over slots, CWE-policy+ruleset as the "ontology"
seam, fail-closed VerifyProcessor firewall, kiro-* steering) and additionally builds
the evolve loop on that substrate. **Task 5.2 done** (commit 5e206df): HarnessX wired as SHA-pinned optional extra
`openultrasast[harnessx]` (pin 274c512) in pyproject; core `dependencies=[]` intact;
`harness_ext.py` is the lazy capability seam (`has_harnessx()` via find_spec — never
imports; `require_harnessx()` lazy import + `HarnessXUnavailableError`). uv.lock
refreshed (universal lock 149 pkgs) but `uv sync --group dev` installs only 57 —
harnessx NOT importable in default/CI venv. **Task 6 done** (commit ef59c0a): agentic plane wired, capability-gated.
`harness_ext.build_sast()` = single lazy HarnessX composition site (HarnessBuilder |
make_context|make_tools|make_control). `hunter_harness.HxScanOrchestrator.run_pool` =
drop-in for run_hunter_pool (one BaseTask per target via ModelConfig.agentic(...).run;
JSON structured-output findings contract). `verify_judge.verify_findings_dispatch` =
drop-in superset of verify_findings (structural by default, llm-judge via
build_judge_prompt/parse_judge_response when extra+verifier model present; evidence-gated
mapping). cli gate hx_hunter/hx_verify (standard mode + configured model + has_harnessx);
else fallback + manifest degradation. Verified construction against real extra in a
throwaway venv (build_sast->HarnessConfig, orchestrator->Harness, judge helpers); only
live agent.run()/provider.complete() LLM calls are offline-untestable (gated, skip tests).
**Task 7 done** (commit 6e87a58): self-improvement loop in `src/openultrasast/improve/`
(validator.py, journal.py, evolve.py). DETERMINISTIC + zero-dep + fully tested:
two bounded levers (rule/policy), EvolveValidator (rejects pattern/severity edits,
enabled->disabled jumps, unknown rules, OOB K/MIN_SCORE), novelty+replay+journal gates,
benchmark->rule_signals.json, hard acceptance gate (recall>=90 AND FP<10 AND score not
regressed AND no matched regression) with byte-for-byte revert, auto-shadow
precision-draggers. Proposer = benchmark per-rule signal; LLM MetaAgent.evolve is the
optional richer proposer plugging into the same gated machinery (offline-untestable).
run_round/run_improvement drive to convergence.
**Task 8 done** (commit 649bd42): detection gate locked into CI as a first-class,
SCORE-INDEPENDENT step. New `openultrasast/gate.py` = canonical corpus map +
DetectionMetrics/DetectionGateVerdict + evaluate_corpus/detection_gate (no score input)
+ merge_gate (ANDs hard detection gate with advisory score gate — score can only ADD a
block, never remove one) + within_tolerance + `python -m openultrasast.gate` entrypoint
(exits non-zero on breach), wired as explicit step in ci.yml AND dagger/ci.py.
8.1 pipeline test proves high score can't unblock a recall-breach; 8.2 byte-identical
golden tests/golden/detection_baseline.json (44/47=93.62%, 0% FP); 8.3 within_tolerance
+ capability-gated HX tolerance test; 8.4 zero-dep guard (planes never import harnessx).
test_detection_benchmarks now sources corpus/aggregation from gate.py (single source of
truth). **`ousast improve` CLI done** (commit 760df7c): self-improvement loop exposed as a
first-class subcommand (`cli.py` `_improve`). Resolves target from a benchmark manifest,
runs run_improvement to convergence, writes accepted ledger to
`<target>/.openultrasast/calibration/rule_policy.json` — EXACTLY where scan/benchmark read
it via `load_ruleset(DEFAULT_RULESET_DIR, rule_ledger_path)`, so the loop closes end-to-end
(improve→ledger→next scan picks it up; `**/.openultrasast/` is gitignored). Flags:
--max-rounds/--recall-floor/--fp-ceiling/--ledger/--journal/--ruleset-dir/--dry-run
(dry-run = throwaway temp ledger, touches nothing). tests/test_cli_improve.py (accept writes
ledger w/ noisy rule shadowed, dry-run untouched, missing manifest fails). README documents it.
**HarnessX provider+budget config done** (commit e255eb2): `[harnessx]` block in
openultrasast.toml — `provider` (anthropic default | openai | litellm), `max_cost_usd`
(2.0), `token_threshold` (120000). `config.HarnessxConfig`. `harness_ext.build_provider`
= single lazy provider factory (validates name BEFORE import → ValueError on bad name
even w/o extra; each provider reads its own key env: openai→OPENAI_API_KEY,
anthropic→ANTHROPIC_API_KEY). HxScanOrchestrator + verify_findings_dispatch take
`provider`/`verifier_provider`; cli threads config.harnessx.* into hunter AND verifier
(both previously hardcoded AnthropicProvider). User runs OpenAI (set OPENAI_API_KEY).
TEST ISOLATION FIX: extra is now installed in the maintainer's local env, so the old
`"harnessx" not in sys.modules` assertions became order-dependent → converted to a
hermetic subprocess fixture `tests/conftest.py assert_cold_of_harnessx`; CLI dispatch
tests now monkeypatch `cli.has_harnessx`→False to simulate extra-absent. Suite is now
deterministic whether or not the extra is installed (137 passed/3 skipped local).
**Task 9 done** (commit bebfc72, tests/test_scan_pipeline_integrity.py, 8 tests):
9.1 end-to-end fallback parity — requested-but-unavailable HarnessX standard scan
(models set, extra absent via monkeypatched cli.has_harnessx) gives BYTE-IDENTICAL
findings to the plain deterministic path, differing only by hunter_pool/verify
degradations; quick mode unaffected by extra. 9.2 per-slot JSON round-trip
(StaticFinding/RankingScore/FileTarget/VerificationResult/ScoreArtifact — StrEnums
compare equal to their str value so generic Cls(**json) round-trips) + real
findings.json reload preserves nested slots (not empty). 9.2 covers the CURRENT
artifact model; the HarnessX processor slot-contract variant stays deferred WITH 6.3.
**Task 6.3 done** (commit b9caeeb): deterministic stages as model-disabled,
slot-contracted processors. `slot_contract.py` (zero-dep): SlotContractMixin
(reads_slots/writes_slots/skip_model=True, validates reads pre-hook + writes post-hook,
raises SlotContractError) + SlotPipeline (orders stages, enforces model-disabled, emits
stage_start/stage_end). `stage_processors.py`: Preprocess/EntryPoint/Rank/QuickFindings/
PolicyScoring/Score as skip_model slot processors; `run_quick_pipeline` BYTE-IDENTICAL to
quick path (parity tested vs gate._quick_scan). Per "bridge, do not map", sync HarnessRuntime
STAYS the top-level driver (NOT rewired into _run_scan); `host_under_harnessx` = lazy gated
bridge disabling model via HarnessX BeforeModelEvent.skip_model (real API: MultiHookProcessor
in harnessx.core.processor; on_before_model yields replace(ev, skip_model=True, synthetic_output)).
Module names differ from design's harness/{slot_contract,processors}.py because harness is a
module not package. 8.4 guard HARDENED: now hermetic (subprocess via conftest
assert_cold_of_harnessx) + covers slot_contract/stage_processors; static scan flags only
column-0 imports so lazy indented imports are allowed. tests/test_slot_contract.py (8).
**Phases 1-4 now ALL substantively complete** (153 passed/3 skipped). 9.2's HarnessX-runloop
slot-serialization-on-resume variant stays Phase-5 (current artifact round-trip done in task 9).
Remaining: task 12 (MCP/opencode commands), task 13 (fusion), Phase 5+ (full HarnessX runloop
hosting, RL). dagger/ci.py retries transient pulls.

Five asks: (1) adopt HarnessX (https://github.com/Darwin-Agent/HarnessX) directly
at the LLM hunter loop, the LLM-judge verifier, and a meta-harness self-improvement
loop, migrating scan flows stage-by-stage; (2) detection rules become versioned,
centrally-governed data with severity from a vendored verycode CWE policy
(https://github.com/norandom/verycode-policies — CWE_Score.tsv, 167 CWEs, 0-5
severity, static/dynamic flags) instead of rule-local severity; (3) rule/policy
adaptation runs inside HarnessX `MetaAgent.evolve` under bounded levers with
replay/novelty/validator gates; (4) benchmarks become actionable per-rule signals
with a hard accept gate + byte-for-byte revert; (5) a 0-100 project score with a
two-condition CI gate.

Load-bearing decisions (research.md D1-D9): HarnessX is an **LLM-agent harness**
(model->tool step loop, message-window contracts), NOT a generic stage pipeline —
so it is adopted only on the agentic plane behind an optional SHA-pinned extra
`openultrasast[harnessx]`, while governance/scoring/benchmark planes stay
zero-dependency. The >=90% recall / <10% FP gate is a hard constraint SEPARATE
from the score reward. CWE-120 is unmapped in verycode -> remap C/C++ buffer rules
to CWE-121 (severity 5). Relates to [[openultrasast-detection-goal]] and
[[kiro-tooling-is-maintainer-only]].
