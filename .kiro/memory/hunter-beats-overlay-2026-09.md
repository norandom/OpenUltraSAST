---
name: hunter-beats-overlay-2026-09
description: "Measured 2026-09-06: the existing tool hunter (no learning) beats the overlay 12/14 vs 5/14 on the vibe-py holdout once scoring is class-aware; the published hunter number was a scoring artifact"
metadata: 
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-06T06:08:15.602Z
---

`ousast pairs --slice vibe-py --split holdout --hunter --hunter-model anthropic/claude-sonnet-5`
(2026-09-06, 17 vendored holdout pairs, hunter = 4 steps, tools read_file/grep_repo/find_refs):

- Published: hunter 0/17 pair-correct, Youden −0.588; overlay 5/17, +0.294.
- Class-aware re-score (detection = finding of the labeled class inside the labeled function;
  silence = no such finding on the fixed side), byte-identical twins excluded (n = 14):
  **hunter 12/14, Youden +0.857, 0 leaks; overlay 5/14, +0.357.**
- Cause of the gap: `pairs._hunter_matches_expected` requires the literal CWE id in the finding
  text and the hunter prompt never asks for one; 24 of 25 vulnerable-side findings were correct
  by inspection and discarded. The 21 non-twin "leaks" are outside the labeled function on the
  trap twin (mostly real defects in a deliberately vulnerable repo).
- Remaining misses: `extremely-vulnerable-flask-app-account-before-request` (pickle `loads` of a
  cookie, no import in the excerpt) and `vulnerable-python-apps-bad-mvc-do-get` (label says CWE-79,
  hunter reports SQL on the same lines; label suspect).

Raw artifacts: `benchmarks/measurements/2026-09-06-vibe-py-holdout-hunter-*.json`.
Brief that builds on this: `.kiro/specs/learning-harness/brief.md` (auto-classifier as routing
key, per-class hunter configs, class-aware scorer, split by construction, HarnessX evolve loop).

**Why:** confirms the roadmap thesis (recall from the model with tools) and shows the harness has
been optimizing the wrong component; the user's insistence on an auto-classifier is what makes
detection/silence/leak well-defined at all.

**How to apply:** never quote the hunter's pair number from the text-token scorer; class-aware
scoring first. Related: [[closed-loop-train-on-test-leak]], [[corpus-defects-blocking-measurement]],
[[authorization-obligations-spec-2026-09]].
