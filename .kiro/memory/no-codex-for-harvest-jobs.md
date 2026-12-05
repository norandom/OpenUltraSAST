---
name: no-codex-for-harvest-jobs
description: Maintainer directive 2026-10-10 - stop using Codex for the unseen-harvest/draw jobs; implement directly
metadata:
  node_type: memory
  type: feedback
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-10T15:11:37.400Z
---

2026-10-10 the maintainer said "stop using codex for these jobs. it's not working." Context: a run of Codex-built changes (resolution/enumeration cache, the BankedGitHub subclass) passed its fake-client unit tests but did NOT actually bank to the bucket at runtime, and the bug took a long instrument-led hunt to find. The maintainer was watching CPU/bucket directly and caught that the "progress" was hollow.

**Why:** Codex-generated wiring here produced plausible-but-wrong behavior (green tests, empty bucket) - exactly the instrument trap AGENTS.md warns about - and the back-and-forth was slower than fixing it directly.

**How to apply:** For the unseen draw / harvest / bank work (benchmarks/unseen/*), implement edits directly (Edit/Write) and gate them myself; do NOT delegate to the Codex MCP. Prove every change against the LIVE instrument (the real <corpus-bucket> bucket, real counts) not just offline fakes - a fake-client test passing is not evidence the live path writes. This narrows, for these jobs, the general [[use-codex-for-implementation]] approach. Other, well-specified implementation may still use Codex at the maintainer's discretion.
