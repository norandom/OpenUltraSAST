---
name: release-working-principles
description: "2026-10-12 standing directive, 4 rules for all work going forward: (a) plain English, no mannered prose; (b) report with established security-engineering metrics, not invented ones; (c) devops mindset = ship and deploy, stop dancing around the local-vm/kube split; (d) research phase = local exec, post-deployment = observability."
metadata:
  node_type: memory
  type: feedback
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-12T16:23:58.919Z
---

Four rules the maintainer set for all work from 2026-10-12 on:

**a) Plain English, non-mannered prose.** Docs, commit messages, comments, chat. No em dashes, no
significance inflation, no rule-of-three, no bold-label lists. See [[valid-detection-benchmark]].

**b) Established security-engineering metrics for reporting.** Report with metrics a security engineer
already recognises (recall / true-positive rate, precision, false-positive rate reported as false alarms per
100 pushes, exploit-verified findings, MTTD/MTTR). Do NOT invent
project-local "chaos metrics". This is why the SZZ-pool 3.3% number was retired. See
[[valid-detection-benchmark]].

**c) Clear devops mindset: ship and deploy.** Stop dancing around the local-vm / kube / ax combo as if
it were the point. Devops means shipping and deploying. Frame work in those terms, not in terms of
which box ran it.

**d) Research vs deployment split:**
- During RESEARCH, local execution is key (the local VM is the dev/research box).
- After DEPLOYMENT, observability is key (OpenObserve traces, the plane's telemetry).

**Why (the actual trigger):** the maintainer said the prose had got so mannered he could not read it
well, and the metrics looked "very AI" (invented, not something a security engineer would recognise).
So these are not style preferences, they are a readability and credibility problem to fix. Plain enough
that the maintainer reads it on the first pass; metrics a reader already trusts.
**How to apply:** write plainly; report in recognised security metrics; talk about shipping/deploying
and observing, not about the VM/cluster plumbing; develop locally, observe in prod.
Supersedes the metric framing in [[g0-pool-frozen-baseline-blocked]] and
[[evaluation-target-mismatch]]. Related: [[target-architecture-ax-plane]], [[trunk-based-no-branching]].
