# Handover -- access-control-prover (2026-10-30)

Status snapshot for resuming implementation. Authoritative sources: tasks.md checkboxes
+ git log (verification rule below). This file is a map, not a substitute.

## Position

- 49 sub-task checkboxes done (43/47 numbered + 6 non-numbered), 4 remaining,
  ALL PUSHED. Branch == origin/main == `ea33222` (verified 2026-10-30).
- Done: majors 7 (abstract evidence), 8 (resolution), 9 (summaries/paths),
  10 (three-way judgment incl prover integration), 11 (registry + label-blind
  acquisition incl first real run), 12.1-12.4 (bundles, provenance/funnel,
  gates, four-arm), 13.1 (metamorphic laws), 13.2 (cross-component scenarios).
- Remaining: **12.5 (mid-task, uncommitted)**, 12.6, 13.3, 13.4 (admission, LAST).

## Uncommitted work in tree (task 12.5, implementation written, NOT yet verified)

- `benchmarks/valid/prover_admission.py` -- NEW. `AdmissionManifestError(ValueError)`,
  `AdmissionManifest` frozen (11 fields: produced_by/reviewed/label_isolated/spent/
  population_role/analyzer_revision/fact_set_digest/acquisition_record_digest/
  configuration_digest/population_digest/labels), `validate_admission_manifest(payload, *,
  expected_acquisition_digest=None)` w/ refusal order malformed -> producer -> unreviewed ->
  label-isolated -> label-exposure (FORBIDDEN_LABEL_MARKERS from tools.fact_init) ->
  acquisition-output-changed (only when expected kwarg given + mismatched) -> spent -> accept.
- `tests/test_prover_admission.py` -- NEW, 10 tests (valid/malformed/unreviewed/
  label-exposure/acquisition-mismatch/matching-digest/spent/deterministic/frozen/producer).
- Honest RED captured: exit=2, `/tmp/opencode/p125_red.out`.

## Resume steps for 12.5

1. Green run: `pytest tests/test_prover_admission.py` (expect 10 passed, exit=0).
2. Statics: ruff check+format both files; C901 select (`ruff check --select C901 --config
   'lint.mccabe.max-complexity=10'`); mypy WITH src anchors (prover.py, producers.py) +
   both files in the set.
3. Regression: `-k "obligation or hunt_prover or producers or prover_arm or symbol or
   call_resolution or inheritance or summaries or dominance or abstract or witness or
   judgment or prover_judgment or mapping or registration or fact_init or metamorphic or
   scenarios or run_manifests or development_runner or gates or four_arm or admission"`
   (baseline 593 passed 2 skipped).
4. Greps TODO/FIXME/HACK/XXX + api_key/secret/password.
5. Self-review (kiro-review protocol): Reqs 12.1/12.2/12.3/12.6/12.8; consumes-only
   relationship to valid-detection-benchmark.
6. kiro-verify-completion fresh printed exit codes.
7. Mark tasks.md line ~287 `[x] 12.5 ...` (grep '12\.5' first, NO trailing period).
8. Selective commit `feat(access-control-prover): 12.5 admission manifest consumption`
   (prover_admission.py + test + tasks.md; NEVER `git add -A`).

## Then

- **12.6** (tasks.md 294-300): paired scoring vulnerable/fixed twins + reviewed ordinary +
  indeterminate rate/coverage/runtime/instruments; NO-GO on pre-registered gate failure.
- **13.3** (four-arm dev regression vs 2026-10-28 baseline; Depends 12.4+13.1+13.2).
  BEFORE the real run: widen acquisition candidate identity to (language, kind, name) --
  the 11.4 gate's (kind,name) identity caused 18/63 cross-language contradiction rejects
  in the real acquisition run (digest bc17669913df, artifact
  `~/ousast-results/acquisition/development-bc1766.json`, accepted 45).
- **13.4** admission LAST (one shot, externally prepared untouched manifest,
  evidence-backed GO/NO-GO; Depends 12.6, 13.3).
- Pool re-audit (3/12 sampled pre-2019 negatives carry real bugs) is owned by
  valid-detection-benchmark, NOT this spec.

## Governing plan

Accepted systematic risk plan (recorded in session, 2026-10-30): pre-registered readouts
on frozen inputs, cheapest uncertainty-killing first; nothing touches the admission
population until everything else is read; 13.4 is a single shot on a sealed population.
Execution order: 12.5 -> 12.6 -> 13.3 (dev pool only) -> 13.4 admission LAST.

## Operating rules (hard-won)

- TDD: RED before implementation; judge pytest by PRINTED exit code
  (`pytest ... < /dev/null > file; echo exit=$?`), never through a pipe.
- Verify git log/status before ANY commit-state claim. This session logged 21
  fabrication incidents in assistant compression drafts (fake commits, invented
  implementations) -- every one caught by git/shell verification BEFORE anything false
  was acted on. The repo was never polluted. Root cause: compression drafts narrating
  planned work as completed. Rule: execute first, compress only actual command output.
- mypy needs src anchor files in the set when checking benchmarks/tests files;
  benchmarks/ is a package (has __init__.py).
- Never import test_hunt_prover into mypy-checked tests (pre-existing mypy debt there);
  use the local `_commit()` git-helper convention instead.
- Statics: McCabe <=10 touched fns (grandfathered: prove_change 45, _collect_stmt ir.py 12,
  check/enforcement/paths/policy/shapes/siblings/trace), <=50 LLOC/fn, <=400 LLOC/module,
  engine purity (no framework names in engine modules), idiomatic naming.
- Known pre-existing full-suite failure: test_independent_population (offenders all under
  benchmarks/, sources={'benchmarks':73,'src':0}) -- NOT this spec's.

## Environment notes

- DCP context-pruning plugin configured (`/home/mc/.config/opencode/dcp.jsonc`:
  maxContextLimit 850000 / minContextLimit 500000) and load verified in the log, but the
  thresholds-in-effect were never printed; a recheck was requested and is still pending.
  A fresh session is the clean behavioral test.
- Real artifacts live outside the repo under `~/ousast-results/` (acquisition/, prover/,
  valid/train clones); gate-1 baseline measurements in
  `benchmarks/measurements/2026-10-28-access-control-prover/`.
