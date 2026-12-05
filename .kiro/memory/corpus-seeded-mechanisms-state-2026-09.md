---
name: corpus-seeded-mechanisms-state-2026-09
description: "State of the corpus-seeded-mechanisms spec (Sept 2026), the closed-loop design decision, and the first leave-one-out numbers"
metadata: 
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-05T13:00:02.926Z
---

Spec `.kiro/specs/corpus-seeded-mechanisms` (approved by the user in session 2026-09-05, "continue with corpus-seeded-mechanisms") implements the Clearwing-style variant loop: trusted pairs -> text-free structural shapes (`semantic/variants.py`) -> mechanism store (`origin=corpus`, deterministic ids) -> variant search in MAP at `suspicion` (`semantic/variant_search.py`) -> leave-one-out (`semantic/loo.py`, `pairs --loo`) -> `mechanisms` improve lever (`improve/validator.py`, `improve/evolve.py`). Completed 2026-09-05 after six review rounds; fourteen commits pushed to origin/main (4d56b3c..381ea7b). Measured: `ousast improve` on the python-vulnerable target with vibe-py candidates admits 4 records, human holdout 0 -> 6 of 17 pairs correct, Youden +0.353.

First leave-one-out (vibe-py vendored, 35 pairs): 11 detected, 21 silent, Youden -0.086, 16 teaching pairs; the `execute/1 parameter` shape taught by 7 pairs over-matches Real-Vuln trap twins (14 leaks). sast/vfc-js/github never teach (advisory tier); local labels name no sink call.

**Why:** the user asked for detection as a closed-loop problem. The loop is: leave-one-out misses propose admissions, holdout leaks propose retractions, the existing per-profile clause decides over the metric the lever changes (variant search on holdout pairs), rejection reverts the store byte for byte. Design deviation recorded: the overlay scorer cannot see the store, so the mechanism gate uses variant-search metrics.

**How to apply:** exporter writes `.openultrasast/calibration/mechanism-candidates.jsonl` (`ousast mechanisms export --slice S`); only the lever writes `mechanisms.jsonl` (the scan reads it). Retraction is a `retracted = true` tombstone. `ousast improve --pair-catalog ...` runs the lever by default when `<target>/.openultrasast/calibration/mechanism-candidates.jsonl` exists (`--mechanism-candidates`, `--mechanism-store`, `--no-mechanisms`); reverted mechanism keys are blocked outright. Next levers for recall: more `seeded`/`reviewed` pairs with sink-bearing labels, guard-aware shapes (fixed twins are trap functions, so guards are mostly `none`), and the engine specs (reachability, overlay-ir-completeness). Related: [[pair-corpus-honesty-state-2026-09]], [[overlay-gaps-diagnosis-2026-09]].
