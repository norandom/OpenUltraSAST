---
name: options-via-menu
description: Present solution options to the maintainer as a selectable menu (AskUserQuestion), not prose lists
metadata:
  type: feedback
---

On 2026-09-24 the maintainer said: "please provide solution options via menu going forward".

**Why:** choosing from a menu is faster than parsing option lists in prose, and it makes the decision explicit.

**How to apply:** whenever a turn ends with a real choice between approaches or next steps, use the
AskUserQuestion tool with 2-4 options (recommended one first, marked "(Recommended)"), each with a one-line
trade-off. Keep the surrounding report short. Don't use it for choices with an obvious default. Related:
[[vulnerabilities-over-plumbing]].
