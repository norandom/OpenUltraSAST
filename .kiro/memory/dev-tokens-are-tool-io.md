---
name: dev-tokens-are-tool-io
description: "Measured 2026-09-29 -- 90% of development tokens in this project are my own tool I/O (heredoc scripts + printed output), not reasoning; how to work token-lean here"
metadata:
  node_type: memory
  type: feedback
  originSessionId: c09e30b2-39a4-4564-bc31-6ea71ffaa198
  modified: 2026-09-29T15:18:41.975Z
---

Session c09e30b2 transcript (34 MB, 6.3M chars unique, re-sent every turn): tool_use input 47.5% (2,280 Bash
calls, mostly inline Python heredocs), tool results 42%, assistant text 6%, thinking 2%, user 2%.

**Why:** the maintainer said the system "needs too many tokens to be developed further" and pointed at Spotify
Portal (delegate bulk reads/boilerplate to a cheap model; 90% on bulk reads; 10-30 s latency, no edit/reasoning
delegation), claude-mem (already active here; cross-session recall only) and google/ax (orchestration runtime,
K8s + Agent Substrate; not a per-task token saver, too heavy for the 7 GB host).

**How to apply:**
- Put any script used twice into the repo (benchmarks/...) and run it by name; no heredocs over ~15 lines.
- Print summaries, never dumps: counts, verdicts, the few lines needed; `| tail`/`cut` by default.
- Large reads (>~350 lines) and broad exploration go to a forked/narrow subagent or a cheap-model reader that
  returns conclusions, not file contents.
- Re-measure with the transcript analysis (json per line: count tool_use input vs tool_result chars) to check.
Related: [[model-calling-was-broken-2026-09]], [[independent-eval-v1-state-2026-09]].

Read guard LIVE (2026-09-29): .claude/settings.local.json PreToolUse Read -> benchmarks/dev/read_guard.py denies whole-file reads over 350 lines; use offset/limit or bulk_read.py. Proven in-session.
