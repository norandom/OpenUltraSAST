---
name: fusion-implemented
description: Fusion (Phase 13) — two-panel adjudication engine, where it lives and how it's wired
metadata:
  type: project
---

**Fusion = OpenUltraCode-style two-panel deepening** for findings needing more reasoning
than ranker→hunter→verifier→mapping (committed 867bd53, Phase 13 of the
`openrouter-sast-harness` spec — NOT the harnessx-self-improving-rulesets spec).

`src/openultrasast/fusion.py` (zero-dep core + lazy LLM path):
- `fusion_triggers(finding, verification=None, *, high_assurance=False)` deterministic policy:
  severity:critical/high, verifier_disagreement (NEEDS_EVIDENCE), evidence_conflict
  (REJECTED+reachable), gates_risky_fix (reachable+high sev), high_assurance_request.
- Two deterministic panels: `_panel_a` (vulnerability-leaning), `_panel_b` (FP-leaning),
  each steel-mans both cases. `_reconcile` = deterministic decider → `FusionDisposition`
  StrEnum (ACCEPTED/REJECTED/MITIGATED/DEFERRED/BLOCKED).
- `fuse_finding(...)` deterministic; `fuse_findings_dispatch(findings, verifications, *,
  panel_model, decider_model, provider, use_harnessx, high_assurance, mitigated_ids)` —
  only fuses triggered findings; LLM panels via build_provider + harnessx llm_judge helpers
  when panel_model+extra present, else deterministic + "fusion_llm_unavailable" degradation.
  Decider stays deterministic/auditable even on the LLM path.
- `FusionDecision.to_dict()` discloses disposition/decision_source/panels/votes/model_ids/
  degradations/warnings.

Wired: config `[fusion]` (enabled default True, panel_model, decider_model, high_assurance)
in config.FusionConfig. cli `_run_scan` runs a `fusion` stage in STANDARD mode only (quick
never fuses), writes `fusion.json` + manifest `fusion` block (via reports.write_manifest new
`fusion` param) + `_fusion_summary`. Added to 8.4 zero-dep guard list. Tests: tests/test_fusion.py (16).
README "Fusion (deepening) ✅" documents config. [[harnessx-rulesets-spec]]
