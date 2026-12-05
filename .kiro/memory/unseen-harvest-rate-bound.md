---
name: unseen-harvest-rate-bound
description: "The unseen draw is GitHub-rate-limit bound, not CPU bound; the real tax was uncached used-set canonicalization, now bucket-cached"
metadata:
  node_type: memory
  type: project
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-10T15:11:27.363Z
---

2026-10-10 diagnosis (measured, instrument-first per AGENTS.md). The unseen draw's "never finishes / low CPU" was NOT enumeration or extraction. The real bottleneck: `benchmarks/unseen/eligibility.py::canonicalize_used` resolves the ENTIRE exclusion/used-set (measured 4,499 names: pairs 696, pointers 516, populations 28, harvest 446, units 221, measurements 267, sweep 1775, memory_s3 550) via serial GitHub `get_repo` on every launch, before any harvesting. That is ~30 min network-latency-bound (hence low CPU) and burns ~4,499 of GitHub's 5,000/hr budget before real work. It re-ran every launch because the earlier resolution-cache only banked via `BankedGitHub.resolve`, while canonicalize calls `eligibility.resolve -> get_repo` directly.

Fix (7b711a6): bucket-cache at the real choke point. `CorpusBank.cache_repo`/`get_cached_repo` store one object per normalized name at `<prefix>/repos/<sha256(name)>.json`, NOT seed-scoped (repo metadata is seed-independent, shared across runs/seeds); 404s cached as None (found-but-None) so known-missing repos are not re-fetched. `BankedGitHub.get_repo` checks local journal -> bucket -> GitHub (+bank). Covers canonicalize_used, advisory_index and candidate resolution. Proven live: repos/ fills 1:1 with resolutions.

Drafting 100 repos still needs ~4 GitHub calls/candidate (get_repo+get_commit+get_license+OSV) x ~2000 candidates at ~5% yield ~= 8-10k calls => first full draft is ~3-4h, GITHUB-RATE-LIMIT bound regardless of cores/workers. More workers do NOT help (shared 5k/hr cap). See [[openultrasast-detection-goal]].

Durability model now (maintainer: "buckets, not local persistence"): bucket `<corpus-bucket>` @ http://<lan-host>:9001 (creds in .env CORPUS_S3_*, boto3 needs path-style + SigV4). Layout under `unseen/<seed>/`: decisions/ (extraction accept/reject, key sha256(repo+fix)), resolved/ (per-advisory resolution), advisories/list.json, repositories/; and shared `unseen/repos/` (get_repo cache). Resume = list the bucket. Supervisor/watchdog retired; only a minimal relaunch-on-exit liveness keeper (`~/ousast-results/plane/unseen-draft/relaunch.sh`, flock, Discord ping on terminal events). Commits: 95bed70 full-objects clone (no blob:none per-blob lazy fetch), 857263d extraction bank, 21aebe8 enum/resolution cache, 7b711a6 get_repo cache. See [[freeze-source-for-long-runs]].
