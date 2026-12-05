---
name: hunter-learning-loop-direction
description: "2026-10-13 maintainer direction after the valid pilot: the LLM hunter's search is too bad to threshold ('a threshold at 50:50 is coinflip optimization'); fix it with an annotation model for the LLM plus statistical ablation ('feature engineering + math'), under the existing learn harness; thresholds and proof come after. Spec .kiro/specs/hunter-learning-loop (requirements generated 10-13, awaiting approval)."
metadata:
  node_type: memory
  type: project
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-13T06:48:05.139Z
---

Maintainer, 2026-10-13, in order: (1) "the hunter would then need a dspy process now, so that we iteratively
refine our llm integration ... the key is to produce enough information for the llm to use it correctly";
(2) "threshold based assessments come later. right now the search is too bad. if I cut a threshold at 50:50 that
is coinflip optimization. what we need rather than that is an annotate model for the llm, with statistical
ablation"; (3) "the answer to our problem is feature engineering + math"; earlier: "proof should be a resort to
face with certainty. before our search problem needs to be solved to reduce what we have to proof."

**Why:** the pilot ([[valid-detection-benchmark]]) showed the hunter at 5/12 recall and 54 false alarms per 100
after the classifier, with 250 of 343 'vulnerable' ordinary suspicions >10 lines from the diff. My filter sweep
(conf>=0.8 + within 10 lines + drop config_secrets -> 8.8/100) was rejected as threshold tuning on a bad
search. Proof-on-everything was rejected earlier.

**How to apply:** do not propose confidence/scope cuts or operating points as the fix. The work is: a named,
versioned annotation model (diff hunks with line numbers, enclosing function + callers, entry points, roles,
framework facts, def-use, guards/obligations, closed family list + classifier answer format) computed from the
repo only (never labels/advisories), and pre-registered paired ablations (same changes, one annotation
on/off, cluster bootstrap by repo + paired test, per family) that decide what stays. Accept a prompt/annotation
change only when compile folds and held-out folds are both non-negative, one strictly positive, no family below
its regression budget, prompt length capped, one change per round. Training set sourced apart from the 252-change
pilot (~100 advisories -> ~40 positives, repo folds, leak audit); pilot run once per accepted program to report
the gain. Harness facts: `learn/program.py` is the DSPy-style program; `compile.py` today picks best score on one
split (no train/holdout rule, no per-family check, no length cap); `experiments.py` has paired A/B with cluster
bootstrap + McNemar; the hunter (`tool_hunter.py`) has a hard-coded 4-sentence prompt, free-text family, no diff,
no Caller cache. Spec: `.kiro/specs/hunter-learning-loop/` (requirements generated 2026-10-13; design next,
`--gap` recommended). Related: [[learned-decisions-not-hand-tuning]], [[closed-loop-train-on-test-leak]],
[[search-with-proof-direction]].

**State 2026-10-14 (overnight):** access-control pool frozen (5 fix pushes, 48 verified locations, 100 ordinary). Feature table built (3 builds; two producer/instrument bugs fixed: diff producer blind to removed lines, empty product file failing the source producer). Screen: deletion_count AUC 0.89 is the reversed-fix construction, entry_point_count 0.83 / caller_count 0.73 on deletion rows are the class signal; semantic producer covers TypeScript only (262/952 rows). Both arms over the pool: 2/5 pushes, 4/48 locations each on different pushes; hunter flags 99/100 ordinary pushes, DSPy 14/90 with 11 invalid-request failures ($6.13). First ablation manifest registered in ~/ousast-results/hunt/ac-ablation-1 (five arms, ~$35), not run. Records: benchmarks/measurements/2026-10-13-access-control-screen, 2026-10-14-access-control-hunt.

**Corrected 2026-10-14 (maintainer, in order):** "these features cannot determine unsafety on code per se. that
is where we are stuck for real"; "language and framework are not features that determine safety issues in
code"; "what you try to do is overfit to the pool ... that is against the idea itself"; "at the end we need
control related features"; "the error was that features we selected were mainly sw and not security features".
Consequences: the decision object is the ordered trace (entry, hops with guards in control-flow order,
operation with argument provenance, verdict) from `access-control-prover`; no model fitted on the pool, no
compiled prompt, no tuned threshold; the judge reads the trace zero-shot; the ablation only selects trace
components. I built and then deleted a fitted logistic/boosting model over the shape features: do not do that
again. Implementation deliveries now go to Opus subagents (see [[use-codex-for-implementation]]).


**Pool prover result 2026-10-14 (delivery B code 17e07b3, pool v2, 483 changes, 0 instrument failures):** recall 15/23 = 65% (Wilson 45-81), locations 55/93, false alarms 15.0 per 100 ordinary pushes (69/460, cluster 95% 8.7-21.3), precision 17.9%, median 0.8 s per change, 19 changes over 120 s (kimai 998 s max), seatunnel and byobu uncovered (no entries recognised). Handler-only operations (a Stapler/Tornado/Remix handler with no guard and no named call) carry 9 of the 15 catches AND 22 of the 69 alarms; `jenkins-outbound-connection: connect` alone flags 18 ordinary pushes for 3 catches; mage-ai's Tornado handlers flag 11 of 20 ordinary pushes. Deliveries C/D (argument provenance, control-flow dominance) were not in this run; the next pool run must be on D code and be read by provenance (request_input reaching connect/lookupCredentials), not by operation name alone. Results in ~/ousast-results/hunt/ac-prover-2/run/summary.json.

**DSPy arm on the same pool 2026-10-14 (program 9361d81e, all producers, zero-shot, 483 changes, $13.98, median 34 s, max 314 s):** recall 8/23 = 35% (Wilson 19-55), false alarms 11.3 per 100 ordinary pushes (52/460), precision 12.1%; 41 changes had a loop parse failure, 1 a parse failure. The prover (65% recall at 15.0 alarms) beats the model arm on the same pool with no model call. Summary at ~/ousast-results/hunt/ac-train-2/dspy-1.summary.json.

**Ablation 2026-10-15 (~/ousast-results/hunt/ac-ablation-2, program 9361d81e at e514551, 23 fixes + 92 ordinary, five arms, dry run because <40 positives):** full 12/23 at 0.174 suspicions per push; removing callers or obligations each costs 3 catches (-0.13 recall, CI -0.30..+0.04); removing entry points or hunks costs 1 catch; removing hunks raises suspicions to 0.283. Every interval crosses zero, so decisions.json says "drop" for all nine annotations by the dry-run rule, which is a sample-size statement, not evidence; the only readable direction is callers and obligations (the control components) matter most and hunks mainly suppress alarms.

**Pool rerun on delivery D 2026-10-15 (03d925f, ~/ousast-results/hunt/ac-prover-3):** push-level result identical to delivery B (15/23, 69/460, 479 of 483 records with the same finding ids); control-flow dominance changed no verdict on this pool. Read by provenance: findings with a request_input argument give 9/23 at 6.3 alarms per 100; restricted to named calls 3/23 at 1.7. But the provenance is uninformative as recorded: handler-only operations get request_input by construction (the handler's own parameters at an http boundary), while named calls mostly carry "unknown" (fields, locals, builders like $this->form->getState(), credentialsProvider, ACL.SYSTEM) or no arguments at all (HttpURLConnection.connect() takes none; the sensitive value is the receiver). Two instrument gaps to spec next: receiver provenance, and bounded intra-procedural def-use from parameters to locals (the Clearwing-style step). Reader: scratchpad provenance_read.py / prov_detail.py.
