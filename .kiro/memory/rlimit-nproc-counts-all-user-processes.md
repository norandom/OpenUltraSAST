---
name: rlimit-nproc-counts-all-user-processes
description: RLIMIT_NPROC set in a child counts every process of the real uid machine-wide; an absolute cap (128) breaks any fork on the developer host and passes in Codex's sandbox and on the cluster (root, empty sandbox) -- hit twice on 2026-10-05
metadata:
  type: feedback
---

Twice on 2026-10-05 Codex set `resource.setrlimit(RLIMIT_NPROC, (128, 128))` in a preexec_fn (verifier `_sandbox.py`,
then executor `_task_run`). On this host the user runs several hundred processes, so the child's first fork fails
with EAGAIN: bwrap "Creating new namespace failed: Resource temporarily unavailable", or a build's `mkdir` fails and
dash exits 2. Both passed in Codex's sandbox (few processes) and on kube-ax (root in an empty gVisor task).

**Why:** RLIMIT_NPROC is per real uid across the whole machine, not per process tree, and the kernel counts
THREADS (this host: 95 processes but 419 threads), so `processes + 128` still fails: bound on the thread sum from
`/proc/*/status` `Threads:` plus a margin.
**How to apply:** bound relative to the current count (`current + N`), or apply inside a user namespace; always run
Codex's tests on the host before merging (see [[use-codex-for-implementation]]); a test that forks ~300 children
first catches it.
