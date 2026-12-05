---
name: steer-back-to-driver-and-proof
description: "2026-11-30 maintainer decision - three lines only (driver, proof, developer sees it); DSPy-compiled driver on the trace is wanted; search-with-proof active; nine specs superseded"
metadata:
  node_type: memory
  type: project
  originSessionId: 6a7dfb21-2127-44a2-a047-1cbfd5ae1454
  modified: 2026-11-30T08:18:35.687Z
---

On 2026-11-30, after a project review, the maintainer redirected the project. Their words: "for me it's prio that the driver (augmented by abstract interpreation and wrapped into probablistic dspy loops) finds bugs I want to avoid. it seems the project drifts and bug finding is not focused"; "my search with proof got somehow benched, but it's important for developers to see that nowadays"; "supersede the respective specs and the roadmap but take those open tasks needed with me".

Recorded in `.kiro/steering/roadmap.md` (top section, steps N0-N6), `overview.md`, `detection-quality.md`, `.kiro/breadth.toml`:
- Three lines of work, nothing else: driver = model-driven hunter (`hunter-learning-loop`, new group 7) reading the prover trace/engine facts, sampled and DSPy-compiled on training repos; proof = `search-with-proof` (active again, new group 7); developer sees it = `pre-push-safety-net` task 18.
- Benchmark (`valid-detection-benchmark`) and `detection-core` are frozen as built; 11.6 waits until the driver shows a gain.
- Superseded: contributor-scan, learned-decision-engine, reachability-flow-model, authorization-obligations, finding-feedback-loop, flow-aware-ranking, zero-with-a-reason, ir-consolidation, mcp-shift-left-agent.

**Why:** no detection measurement since 2026-10-31; November went to benchmark machinery, contributor-scan packaging and release work; the maintainer sees that as drift from the actual project.

**How to apply:** before starting work, name which of the three lines it is on and the number it moves; if none, say it is plumbing and ask. This narrows [[hunter-learning-loop-direction]]: "pool never trains / no compiled prompt" now reads "admission populations never train; the driver may be compiled on training repos, on the trace, and must pass the reversed-pair probe". Still open for the maintainer: which bug families and repo kinds are "bugs I want to avoid", spend ceilings, and who owns the 30 s gate. See also [[search-with-proof-direction]], [[vulnerabilities-over-plumbing]].

**Second decision, same day (2026-11-30):** scope cut to "a safety net that produces evidence". One line of work until read: `dspy-driver` stage one (example book, wire prover trace + Joern results into the driver, E0 delivery check, E1 baseline; requirements approved, staged so later stages enter only by a read result). The kube/AX plane is RETIRED and to be cut from the tree (roadmap steps C1-C5; C1 = move `plane/memory.py` + `plane/budget.py` out first, they stay). search-with-proof is DEFERRED to a follow-up spec once E1 is read: Docker on a dedicated runner, no external sandbox (no AX, gVisor, cluster). Driver memory on RustFS in three stages: M1 cache (stage one), M2 case memory of verified examples, M3 curator that prunes. The maintainer's standing condition: designs must be empirically measurable, not theoretic; no spec circles that cement unproven systems. This supersedes [[target-architecture-ax-plane]] and [[kube-ax-cluster]] as directions.
