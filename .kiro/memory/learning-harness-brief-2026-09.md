---
name: learning-harness-brief-2026-09
description: "learning-harness spec: implemented through group 4 + task 5.1 (2026-09-06); auto-classifier routes to per-family detectors; four review rounds; what each rejection was hiding"
metadata:
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-06T00:00:00.000Z
---

`.kiro/specs/learning-harness/` — approved and implemented through group 4 and task 5.1 as of
2026-09-06 (tip `d2ebb58`). Groups 1–4 ticked; 5.2 (live round zero) and 5.3 (first evolve rounds)
are the only open tasks.

The user's direction (their words): the harness "should not train one detector but have a set in
which to improve the classified detection. we need an auto classifier." Earlier: "it is neither
iterative nor improving. the system isn't learning, and the results have ceilings."

**Four review rounds, and what each rejection was hiding — these are the failure shapes to watch
for, because every one of them reported a smaller number rather than an error:**
- the fixed side judged against the *vulnerable* side's line ranges (84% of pairs have different
  spans), and later 28 more rows resolving a span on one side only: a leak recorded as silence
- round zero measuring every family with the generalist, whose `family:unknown` earns no credit
  against any real family: every family baselining at a structural zero
- the cross-family sweep counting absolute failures instead of negative flips: every round rejected
  for damage it did not do
- the meta-agent proposer unable to propose, twice — first a stub, then a `ModelConfig` passed as a
  string with the `AttributeError` swallowed into a reason that reads like the model declining
- `refused_holdout` a vocabulary word no code path could produce, its test accepting either outcome
- K runs declared and never threaded; `pairs --k-runs` parsed and discarded, its test grepping `--help`
- **the hunt that ends in prose** (found live, 2026-09-06): the model spends its step budget on tools
  and answers in a paragraph that names the sink and the line, which parses as nothing. One pair,
  same model: recall 0.00 → 1.00 once the loop takes one more turn asking for JSON.

**Corpus facts that cap every number:** 19 repositories straddle the split by declaration; **nine of
the ten duplicate groups sit on both sides of the split** (forks and CVEs harvested twice — the
repository-level split cannot see them); all 29 agent-vfc rows sit at tier `title`, so
`access_control` has **1 train teacher and 4 holdout pairs** and teaches zero obligation shapes.
That is why 5.3 was amended (maintainer, in session) to target `injection` (12 teachers, 10 holdout).

**Why:** the user wants the tool rebuilt as a learning system, and every number it published before
this spec was untrustworthy for four independent reasons.

**How to apply:** new detection work goes through this spec, not through new static shape families.
Before trusting any family number, check it is not one of the failure shapes above — each looked
like a result. Related: [[hunter-beats-overlay-2026-09]], [[closed-loop-train-on-test-leak]],
[[corpus-defects-blocking-measurement]], [[authorization-obligations-spec-2026-09]].
