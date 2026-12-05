---
name: closed-loop-train-on-test-leak
description: "The improve lever teaches from holdout pairs, so the measured holdout gain is inflated; measured on 2026-09-05"
metadata: 
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-06T05:33:23.822Z
---

`ousast mechanisms export --slice vibe-py` seeds candidate shapes from **every** vendored pair
(`select_vendored(select_slice(...))`, no split filter), and `improve.propose_mechanism_edits` then
admits a candidate because it "recovers a currently missed holdout pair". A shape taught by a holdout
pair can therefore recover that same pair. Measured 2026-09-05 on vibe-py (35 vendored, 18 train, 17
holdout): 11 candidate shapes, **5 taught by at least one holdout pair**. Holdout Youden is +0.059
when every pair teaches and **-0.059** when only the train split teaches; 2 of the 7 detections are
self-recovery.

`semantic/loo.evaluate_loo` is honest (it holds each pair out properly); only the lever leaks.

**Why:** the reported "+0.353 Youden on the human holdout profile" from corpus-seeded-mechanisms is
inflated by this, so closed-loop progress numbers cannot be trusted until the split is enforced.

**How to apply:** filter the exporter to the train split (or reject a candidate whose `record.pairs`
intersect the holdout set) before quoting any holdout number. Re-measure the corpus-seeded-mechanisms
baseline afterwards. Related: [[corpus-seeded-mechanisms-state-2026-09]],
[[authorization-obligations-spec-2026-09]], [[pair-corpus-honesty-state-2026-09]].
