---
name: vulnerabilities-over-plumbing
description: The maintainer's priority is vulnerability detection quality; runtime/budget work must not crowd it out
metadata:
  type: feedback
---

On 2026-09-23, after several days of runtime/budget fixes on the PHP transfer replay (portioning, cache, context
output, quadratic loops), the maintainer said: "this isn't progressing, isn't it. since days it's always budget.
the concern are vulnerabilities."

**Why:** the product is judged on finding real vulnerabilities with few false alarms (see
[[openultrasast-detection-goal]]). Runtime work is only a means; days of it produced no detection evidence.

**How to apply:** lead with detection quality — true/false positives on real findings, recall on known CVEs,
sanitizer/ontology correctness. Timebox runtime work; when a run is slow, let it run in the background and keep
working on detection instead of chasing the next wall. Report progress in vulnerability terms (what we find,
what is real, what we miss), not stage timings. Related: [[probe-must-include-every-layer]].
