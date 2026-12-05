---
name: samples-branch-deferred
description: Moving the vulnerable samples (benchmarks/pairs code, benchmarks/fixtures) to a separate branch is deferred until the engine works; safety-net readiness comes first
metadata:
  type: project
---

2026-10-02 the maintainer asked to move the vulnerable samples to a branch, then stopped it: "ok, not now. when
the engine works, we can do this. focus first on having the safety net at ready state".

Scoped at the time: ~550 sample-code files (benchmarks/pairs/{vfc,vibe-py,agent-vfc,owasp,vfc-js,sast,github},
benchmarks/fixtures/*); catalogs/manifests/harvest scripts stay on main; tests/fixtures is plane JSON (not
vulnerable). Dependents: CI's gate, map_gate, pair_gate; 8 test files; harvest and decision-engine labels.
Proposed shape: orphan `samples` branch, `ops/samples.sh` checks it out into the same gitignored paths, CI and
release fetch it, gates fail loudly (never skip) when samples are absent. Open choices not yet asked:
forward-only vs history purge; whether main must hold no vulnerable code at all.

**Why:** detection quality before repo hygiene ([[vulnerabilities-over-plumbing]]).
**How to apply:** do not start this until the engine/safety net is in a working, qualified state; then ask the
two open choices.

**Update 2026-11-30:** the maintainer asked again ("can you move the vulnerabe repos into a branch?") and answered the two open choices: sample code only (benchmarks/pairs code + benchmarks/fixtures; catalogs/manifests/scripts stay), FORWARD ONLY (no history purge), timing = with the plane cut after the dspy-driver baseline E1 is read (roadmap step C6). Do not start it before E1. The maintainer also plans to move the project to a new machine once the spec work is done; this machine has ~2 GB free, so no large clones here. See [[steer-back-to-driver-and-proof]].
