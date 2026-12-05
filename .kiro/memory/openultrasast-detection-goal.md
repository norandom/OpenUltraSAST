---
name: openultrasast-detection-goal
description: OpenUltraSAST detection goal and how recall/precision is measured and gated
metadata: 
  node_type: memory
  type: project
  originSessionId: b4c76be2-07a8-4174-92f2-0e96e1449434
---

OpenUltraSAST's standing detection goal: **≥90% recall of known vulnerabilities
and <10% false-positive rate** for C/C++, Python, JavaScript, and Java, measured
against vulnerable sample repos.

As of 2026-06-21 this is met (quick mode): C/C++ 93.3%, Python 93.3%,
JavaScript 92.3%, Java 100%; overall 93.6% recall, 0% FP. It is enforced as a CI
regression gate in `tests/test_detection_benchmarks.py`.

**How it's measured:** `ousast benchmark benchmarks/manifests/<name>.toml`.
Manifests carry hand-labeled ground truth (CWE/file/line/sink/evidence) over
fixtures in `benchmarks/fixtures/` (modeled on Damn Vulnerable C/C++,
PyGoat/DVPWA, NodeGoat, plus the real kiview/damn-vulnerable-spring-boot-app
vendored MIT). Keep some genuinely undetectable vulns (integer overflow,
second-order SQLi, prototype pollution) in ground truth so recall is honest, and
include safe-API files so precision is real.

**Gotchas:** detection rules are language-scoped in `findings.py`; benchmark
fixtures are excluded from ruff (`extend-exclude` in pyproject) because they are
intentionally vulnerable/unformatted; `benchmark.py` sink matching normalizes
the sink (so underscores match). Related: [[kiro-tooling-is-maintainer-only]].
