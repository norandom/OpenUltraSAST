---
name: mcp-server-implemented
description: Narrow MCP server (Phase 12) — where it lives, the 10 tools, how to run it
metadata:
  type: project
---

**Narrow MCP server for OpenCode integration** (committed 9c917dd, Phase 12 of the
`openrouter-sast-harness` spec). Zero-dependency stdio JSON-RPC 2.0 (newline-delimited),
stdlib-only.

`src/openultrasast/mcp.py`:
- `McpServer.handle(request)` = pure JSON-RPC dispatch (initialize / ping / tools/list /
  tools/call; notifications → None; errors → JSON-RPC error, never crash). `serve(stdin,
  stdout)` = stdio loop. Both separated so dispatch is unit-testable.
- 10 tools, names dotted `openultrasast.<op>`: scan, status, findings, get_finding,
  evidence, artifacts, benchmark, explain, propose_patch (returns
  status=not_implemented — patch oracle deferred), export_report (markdown|sarif).
  scan/benchmark run the bounded pipeline via lazy `from .cli import _run_scan`.
- SECURITY: NO tool exposes shell/exec/docker/command; no tool takes a free-form command
  arg (test_surface_exposes_no_shell_or_exec_tool enforces). status/findings/etc. read
  artifacts from a `run_dir` (returned by scan).

Run: `ousast mcp` (cli subcommand, lazy-imports mcp to keep mcp→cli cycle one-directional).
MCP client config: {"command":"uv","args":["run","ousast","mcp"]}.
Tests: tests/test_mcp.py (tool listing == narrow surface, surface safety, scan→status→
findings→explain→evidence flow, export_report, stdio round-trip). README "MCP server" documents it.
[[harnessx-rulesets-spec]] [[fusion-implemented]]
