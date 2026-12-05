---
name: kube-ax-cluster
description: "The kube-ax cluster (k3s + Substrate + AX) has been removed, per the maintainer on 2026-12-05; do not plan work on it"
metadata:
  node_type: memory
  type: project
  originSessionId: be4cd839-e041-4abd-a6df-f50988d12cce
  modified: 2026-12-05T08:25:10.190Z
---

The operator's kube-ax cluster (k3s + Substrate + AX v0.3.1, used as the `ax` engine-arm lane) has been
removed. The maintainer said so on 2026-12-05: "kube ax has been removed". The earlier access details,
limits and quirks recorded here were deleted as no longer true.

**Why:** older memories still point at it ([[trunk-based-no-branching]] "heavy work on kube+ax",
[[target-architecture-ax-plane]], [[g0-pool-frozen-baseline-blocked]], [[safety-net-ready-operational-first]]).

**How to apply:** treat any instruction in older memories or handovers to run on kube/ax as void. I do not
know what replaces it, or whether the storage and telemetry hosts beside it still exist; ask the maintainer
before assuming either ([[infra-is-operator-owned]]).
