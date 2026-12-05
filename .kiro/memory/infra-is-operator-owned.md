---
name: infra-is-operator-owned
description: "Do not assume infra constraints or solutions; infra (cluster, network, store endpoints, disk) is the operator's domain"
metadata:
  node_type: memory
  type: feedback
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-11T06:14:15.455Z
---

2026-10-11 the maintainer: "generally do not assume such things. infra is in my hands as well." Context: I had repeatedly asserted infra constraints as determined facts/blockers — e.g. "cluster pods can't reach the internal <lan-host> store", "the 9 GB host disk is a hard limit / build will fill it", "it's an AX network-policy matter and is solvable". The maintainer corrected that pods CAN reach <lan-host> if needed (an AX policy matter), i.e. my blocker was an assumption.

**Why:** the maintainer owns and operates the infra (kube-ax cluster, network policy, RustFS/S3, VM disk). Assumed constraints send me down wrong debugging/fix paths and misstate readiness; assumed solutions are equally unwelcome.

**How to apply:** State only VERIFIED facts (a code requirement I read — e.g. batch.py expects a public-HTTPS DNS presign endpoint; a measured df value; a confirmed GHCR anon-pull) and label them as such. For anything about cluster reachability, network policy, store endpoints, disk capacity, image registries, or what is "solvable" — do NOT presume; mark it operator-owned and ask or defer to the maintainer. Prefer bucket/RustFS over local disk (maintainer's standing preference, [[unseen-harvest-rate-bound]]), but don't frame local disk as an immovable wall — the operator can change infra. Build/pull heavy images in CI, not by guessing host capacity. Relates to [[vulnerabilities-over-plumbing]] (don't rathole in infra) and [[g0-pool-frozen-baseline-blocked]].
