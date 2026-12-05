---
name: safety-net-ready-operational-first
description: 2026-10-02 priority: make the pre-push safety net operationally ready (advisory, honest on any repo) before chasing M4; Kubernetes move pauses after groups 1-2
metadata:
  type: project
---

Maintainer 2026-10-02: "focus first on having the safety net at ready state", then chose "Operational first, then
M4". Operational ready = a user can install the pre-push hook on any repository and get honest advisory results:
quick rules + delta engine within the deadline, plane verdicts asynchronously, every skipped check named on the
report; nothing blocks (nothing is qualified to block). Then the decision-engine path to M4 (calibration,
negatives gap, exp-001, leave-one-out curves, adoption, v3 once).

**Why:** detection usefulness before infrastructure ([[vulnerabilities-over-plumbing]]); M4 is far (v2: 0/17).
**How to apply:** plane-on-kubernetes stops after groups 1-2 until this is done; samples move deferred
([[samples-branch-deferred]]).
