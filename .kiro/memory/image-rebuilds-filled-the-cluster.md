---
name: image-rebuilds-filled-the-cluster
description: 2026-10-05 outage cause: CI rebuilt all four task images on every merge (11x that day, ~1.4 GiB new layers each) and filled kube-ax node disks; operator rules for images, tasks, scratch
metadata:
  type: feedback
---

The 17:50-18:10 kube-ax outage on 2026-10-05 was partly ours: `.github/workflows/engine-image.yml` triggers on any
`src/**` push and rebuilds engine, replay, search and openultrasast images from scratch (no build cache), so the
1.37 GB toolchain layer of the search image gets a NEW digest every merge although nothing in it changed; 18 versions
(14 GiB) filled the node disk. Operator now caps the actor image cache at 6 GiB per node (evictions = slow cold starts).

**Why:** nodes unpack every image version they run; a rebuilt base layer is a new 1.4 GiB download and unpack even if
byte-identical content was rebuilt.
**How to apply:** (1) a shared base image (toolchains, JDK, Joern) built only when its Dockerfile changes, task
images `FROM base@sha256` with code in the LAST small layer (deps installed before `COPY src`, then
`pip install --no-deps`); (2) rebuild only on code change, deploy by digest; (3) keep <= 3 distinct images in rotation
(~6 GiB per node); (4) never rebuild per run; (5) images stay public on ghcr; (6) before a burst of merges, batch them
or skip the image workflow. Also: delete tasks right after results; count runs only on `ate.atespace == default`;
big files in /workspace. See [[kube-ax-cluster]].

Result 2026-10-05 night: shared base `ousast-task-base:base-b696c08` (+browser), task images FROM base@sha256, code
last; measured unpacked: search 2.07 GB (18 layers), engine 3.61 GB, replay 3.61 GB (= engine + KB), 12 shared
layers; a code change adds ~10 MB. Workflow runs only on dispatch/tags/Dockerfile/pin changes -> deploy a code change
with `gh workflow run engine-image.yml --ref main`; merges to main use [skip ci] by habit now.
