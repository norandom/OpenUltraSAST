---
name: goal-is-unseen-repo-generalisation
description: The project goal is a safety net that works on unseen repositories; A/B tests exist to prove generalisation; judge every piece of work by push-level catch and false-alarm rates on never-seen repos
metadata:
  type: feedback
---

Maintainer, 2026-10-04: "we want to spread the safety net across repos in general, unseen code. that was the purpose of
the AB tests to see if our approach is generalizeable. right now the focus is shifted towards smth else. I am not
entirely sure we work towards the goal right now."

He was right: two days had gone into infrastructure (kube-ax, gVisor, egress, Cloudflare, JVM speed) and engine
internals (fix-mechanism mining) that moved no generalisation number, and the A/B metric itself (within-pair AUC on
known fix pairs) never measured what a safety net lives on: false alarms on ordinary pushes and catches on real
vulnerability-introducing pushes in repositories never seen.

**Why:** the product is a repo safety net for arbitrary code ([[openultrasast-detection-goal]],
[[learned-decisions-not-hand-tuning]]); corpus-level gains that do not transfer are worthless.
**How to apply:** the roadmap spine is now G0 (frozen unseen-repo pool with vulnerability-introducing and ordinary
commits; push-level catch rate + false-alarm rate) -> G1 re-score existing arms on it -> G2 only changes that move
those numbers (fix mechanisms is one arm, paused after mining) -> G3 BLOCK per family -> G4 delivery on push (kube-ax)
-> G5 v3 + rollout. Before starting any work, state which unseen-repo number it moves; infrastructure only when it
removes a measurement bottleneck. Check this at every report, not just when the maintainer asks.

**Replay environment (2026-10-05):** gVisor replays exhaust the hook's 30 s deadline in the snapshot step on larger repos (1,725 files -> 'deadline_exhausted', nothing analysed) -> a cluster replay at 30 s measures the sandbox, not the user. Maintainer chose: calibrated deadline (measure cluster/native slowdown on 20 changes, replay with 30 s x factor) plus a native VM sample to verify agreement.
