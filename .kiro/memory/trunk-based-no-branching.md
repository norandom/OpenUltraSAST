---
name: trunk-based-no-branching
description: "2026-10-12 directive: work on main only — no feature branches, no git worktrees going forward. Everything collected together on main; local resource constraints mean heavy work runs on kube+ax, not locally."
metadata:
  node_type: memory
  type: feedback
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-12T13:49:24.795Z
---

**Maintainer 2026-10-12: "collect all together and avoid branching going forwards."** Consolidated the repo to
trunk-only: deleted all 11 local branches and removed all 6 `.claude/worktrees/*`, leaving only `main`. Unique
unmerged commits were preserved as `archive/*` tags pushed to origin (engine-typescript, trained-classifier,
unseen-eval, fix-mechanisms, engine-change-scoped-evidence-pass); re-integrate via rebase/cherry-pick if a line
of work resumes. The 2 already-merged and the stale (`spec/openrouter-sast-harness`, `worktree-agent-*`) branches
were deleted outright (nothing unmerged).

**Why:** the branch/worktree sprawl (6 worktrees, 11 branches, 150–900 commits behind) was dead weight and local
disk is scarce; the maintainer wants a single trunk, not parallel lines.

**How to apply going forward:**
- Commit directly to `main` and push (the established pattern this session). Do NOT create feature branches or
  `git worktree add` for new work. If isolation is ever truly needed, prefer a tag/stash over a lingering branch.
- Codex implementation runs in the MAIN checkout (`cd` = repo root), not a worktree — Claude reviews the diff
  and gates before committing to `main`. This supersedes the old "codex on its own branch in a worktree" rule
  in [[use-codex-for-implementation]].
- Heavy/engine work goes to **kube + ax**, not the local host (local resource constraints). See
  [[kube-ax-cluster]] and [[g0-pool-frozen-baseline-blocked]] for the lane and its gVisor-checkpoint blocker.
- "no release" for ordinary pushes: version releases trigger only on `v*.*.*` / `v*` tags (`release.yml`,
  `engine-image.yml`); `archive/*` tags are safe and do not release.
