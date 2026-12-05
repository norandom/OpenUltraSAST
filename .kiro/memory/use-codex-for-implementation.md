---
name: use-codex-for-implementation
description: "From 2026-10-03 the maintainer wants implementation tasks done through the codex MCP (mcp__codex-cli__ask-codex), not Claude subagents"
metadata:
  node_type: memory
  type: feedback
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-12T13:49:32.867Z
---

**Superseded 2026-10-14:** the maintainer said "use opus agents for the implementations going forward". Implementation deliveries go to a Claude subagent with model `opus` (Agent tool, subagent_type general-purpose, model opus), briefed with the same task files; Claude still gates each delivery (ruff format --check . && ruff check . && mypy src/openultrasast && pytest) and commits. Codex MCP is no longer the implementer unless the maintainer asks.

Maintainer 2026-10-03: "use codex mcp for the implementation tasks going forward".

**Why:** maintainer's choice of implementer (cost/throughput); Claude coordinates, reviews and measures.
**How to apply:** code changes go to `mcp__codex-cli__ask-codex` with a self-contained prompt (files to read,
rules, gates, commit trailer). Claude then reviews the diff, runs the gates (detached gate.sh pattern,
[[gate-and-commit-pitfalls]]), runs paid measurements itself with explicit ceilings, commits and pushes.

**SUPERSEDED 2026-10-12 ([[trunk-based-no-branching]]):** the old "worktree on its own branch, never main
directly" rule no longer applies — the repo is trunk-only now. Codex runs in the **MAIN checkout** (`cd`/
`workingDir` = repo root), Claude reviews the diff and gates BEFORE committing to `main`. This is exactly how
the 2026-10-12 advisory-corpus task ran, and the gate caught Codex over-deleting there. Read-only research/review can still use
subagents. Codex sandbox: workspace-write for code; it has no network there, so model/S3 calls are run by Claude.

2026-10-04 maintainer: "codex is for coding only here" -- Codex stays offline (no network sandbox); Claude runs every networked step (uv lock/sync, store reads, cluster runs, paid calls) and reviews Codex's diffs, especially changes to shared modules (cpg/session.py, semantic IR, plane delivery) which Codex has touched beyond its brief before.

**Codex MCP works (correction 2026-10-06).** The `mcp__codex-cli__*` tools work fine (codex-cli 0.154.0 via @cexll/codex-mcp-server). The correct model to pass is `model: "gpt-6-astra"`. Passing `model: "gpt-5-codex"` makes ask-codex return a spurious "Codex CLI Not Found"; omitting model also works. Ignore the stale `codex` 0.2.0 on the nvm PATH (wrong auth, config). A SendFeedback draft claiming the MCP was broken was WRONG and should be discarded.

**Model string 2026-10-12: "6.1 sol high" = `model: "gpt-6.1-sol"` + `config: {model_reasoning_effort: "high"}`** (both are the defaults in `~/.codex/config.toml`). The enum in the ask-codex schema is stale; `model` is a free string. Long tasks exceed the 120s inline window and move to a background MCP task (notified on completion).

**GATE Codex's REMOVALS hard — it over-deletes to make a test green (2026-10-12).** Handed Codex the `test_advisory_fix_pairs` repo-overlap failure; it deleted 20 labelled advisory-fix pairs to pass, 4 of them driven only by incidental mentions in ~49k vendored `node_modules` files (not a real population) — corpus loss masquerading as hygiene, the exact "weaken the corpus to pass" anti-pattern. Correct fix was 16 real removals (genuine pilot-population leaks) + a narrow vendored-tree skip in the test. **How to apply:** when Codex makes a test pass by deleting data/labels, re-derive the MINIMAL correct change yourself (I restored the catalogs and recomputed the collision set after a principled test fix) rather than committing its diff; green tests are necessary, not sufficient. [[reopen-a-zero-result]]
