# Memory index

- [Steer back to driver and proof](steer-back-to-driver-and-proof.md) — 11-30 DECISION: three lines only (DSPy-compiled driver on the trace, search-with-proof active, developer sees it); benchmark frozen; nine specs superseded; narrows the 10-14 'pool never trains' rule
- [Release working principles](release-working-principles.md) — 10-12 standing directive: (a) plain English no mannered prose; (b) report with established security-engineering metrics not invented ones; (c) devops mindset = ship and deploy, stop dancing around local-vm/kube split; (d) research = local exec, post-deploy = observability
- [Trunk-based, no branching](trunk-based-no-branching.md) — 10-12 directive: work on main only, no feature branches/worktrees; repo consolidated to trunk (unique work saved as archive/* tags); codex runs in main checkout; heavy work on kube+ax

- [Engine arm fixed-overhead wall](engine-arm-fixed-overhead-wall.md) — 10-12 clean host: "query=0 wall" was CONTENTION not intrinsic. ENGINE-ON PILOT: regex 1/5, engine 0/5 (budget REFUTED). CORRECTED: engine produced ZERO vuln-family findings (only config_secrets); taint traced no source→sink; tier1/score2.0 was RANKER evidence not a finding (I misread). Option A anchoring REFUTED (nothing to anchor). LLM tier was DISABLED. Levers now: #1 LLM pilot L1/L2 (primary), #2 taint source/ranking, #3 anchoring (later). NOT releasable on detection.
- [Infra is operator-owned](infra-is-operator-owned.md) — 10-11 feedback: don't assume infra constraints/solutions (pod reachability, disk, endpoints); state only verified facts, defer infra to the maintainer

- [Pattern miss is not evidence](pattern-miss-is-not-evidence.md) — 10-13 rule: never dismiss/filter/gate a finding because Semgrep or any pattern engine missed it; matches are features, misses are nothing
- [Codebase breadth and Pathfinder](codebase-breadth-and-pathfinder.md) — 10-13: LOC growth is breadth not rot; map + duplication report + proposal in PATHFINDER-2026-10-13/, breadth ledger .kiro/breadth.toml; cut/unify order P0-P6; hook admission is structurally empty
- [Hunter learning loop direction](hunter-learning-loop-direction.md) — 10-13 annotation model + ablation; CORRECTED 10-14: shape features are software not security features, the decision object is the prover's ordered trace, the pool measures and never trains, no fitted model/compiled prompt/tuned threshold, judge zero-shot over the trace
- [Valid detection benchmark](valid-detection-benchmark.md) — 10-12 DECISION: the SZZ pool is NOT a valid benchmark (retired); no catch/FP number from it is quoted. Valid = sound labels from the fix, app-shaped verified positives, ordinary negatives, unseen repos, whole tool, standard metrics (recall, false-positive rate / false alarms per 100 pushes, precision, exploit-verified findings). Brief: .kiro/specs/valid-detection-benchmark/. Also: write everything in plain English.
- [G0 pool frozen (SZZ, retired)](g0-pool-frozen-baseline-blocked.md) — 10-12: pool-p1 FROZEN (100 repos) but its SZZ labels are not a valid benchmark (see [[valid-detection-benchmark]]); the replay pipeline works (kube `ax` = G1 engine-arm lane, blocked on gVisor checkpoint, use ~/go/bin/ax). freeze recipe inside.

- [Unseen harvest is rate-bound](unseen-harvest-rate-bound.md) — 10-10: bottleneck was uncached 4499-name used-set canonicalization (serial get_repo); now bucket-cached (7b711a6); GitHub 5k/hr bound, buckets-not-local
- [No Codex for harvest jobs](no-codex-for-harvest-jobs.md) — 10-10 directive: implement benchmarks/unseen/* directly + prove on the live bucket; Codex wiring passed fakes but wrote nothing live

- [Goal: unseen-repo generalisation](goal-is-unseen-repo-generalisation.md) — 10-04 correction: judge all work by push-level catch/false-alarm on never-seen repos; infra only if it unblocks that
- [Image rebuilds filled the cluster](image-rebuilds-filled-the-cluster.md) — 10-05 outage: CI rebuilt 1.4 GiB layers on every merge; shared base + code-last layering, <=3 images in rotation
- [RLIMIT_NPROC counts all user processes](rlimit-nproc-counts-all-user-processes.md) — absolute nproc caps break forks on the host, pass in Codex sandbox and on the cluster; bound relative to current count
- [Search with proof](search-with-proof-direction.md) — 10-05 after Cairn: classification hit a precision wall; add agentic fact/intent search that demonstrates findings; BLOCK only on proof
- [Detection goal](openultrasast-detection-goal.md) — ≥90% recall / <10% FP gate, how benchmarks measure it
- [Kiro tooling is maintainer-only](kiro-tooling-is-maintainer-only.md) — keep kiro-*/AGENTS.md out of user docs; OpenCode steers the loop
- [HarnessX rulesets spec](harnessx-rulesets-spec.md) — HISTORY: HarnessX removed 2026-09-30; improvement now comes from plane memory
- [Fusion implemented](fusion-implemented.md) — Phase 13 two-panel adjudication engine (fusion.py), triggers/dispositions/wiring
- [MCP server implemented](mcp-server-implemented.md) — Phase 12 narrow MCP server (mcp.py), 10 tools, `ousast mcp`, surface safety
- [Skill index implemented](skill-index-implemented.md) — Phase 14 ToB skill router (skills.py), routing logic, consumers
- [Hardening & secret scanning](hardening-and-secret-scanning.md) — Phase 15 redaction/retry/budgets + GitHub push-protection gotcha
- [Overlay gaps diagnosis 2026-09](overlay-gaps-diagnosis-2026-09.md) — why sast/vfc pairs score low: walker gaps, scorer ignores coverage, corpus defects, agreed order
- [Pair-corpus-honesty state 2026-09](pair-corpus-honesty-state-2026-09.md) — spec status, commits, baselines, pointer-pair maintainer workflow, open escalations
- [Corpus-seeded-mechanisms state 2026-09](corpus-seeded-mechanisms-state-2026-09.md) — closed-loop variant search spec: status, first LOO numbers, store/lever workflow, follow-ups
- [Authorization-obligations spec 2026-09](authorization-obligations-spec-2026-09.md) — absence bugs as obligations: approved spec, design decisions, why the user wants it, how to implement
- [Closed-loop train-on-test leak](closed-loop-train-on-test-leak.md) — the improve lever teaches from holdout pairs; measured inflation
- [Corpus defects blocking measurement](corpus-defects-blocking-measurement.md) — identical twins, missing TypeScript grammar, context-free excerpts
- [Hunter beats overlay 2026-09](hunter-beats-overlay-2026-09.md) — tool hunter 12/14 vs overlay 5/14 on vibe-py holdout once scoring is class-aware; published hunter number was an artifact
- [Learning-harness spec 2026-09](learning-harness-brief-2026-09.md) — implemented through group 4 + 5.1; four review rounds and the failure shape behind each rejection
- [M1a met, M1b inventory blocker](m1a-met-m1b-inventory-blocker.md) — why the last two vetoes need enumerated-operation evidence, not relaxation
- [Joern-gated tests run nowhere](joern-gated-tests-run-nowhere.md) — image has no pytest, host has no Joern; the mount recipe that runs them
- [Reopen a zero result](reopen-a-zero-result.md) — a uniform zero that tracks the budget is an instrument failure; the user's pushback was right twice
- [Freeze source for long runs](freeze-source-for-long-runs.md) — docker runs mount src live; export HEAD first, one engine container at a time on the 7 GB host
- [Measured portioning 2026-09](measured-portioning-2026-09.md) — 7.9 per-answer cost sizing: 281/406 vs 153; 7.8 loss was an assumed-constant death spiral
- [Probe must include every layer](probe-must-include-every-layer.md) — scale walls are Python between engine calls; run benchmarks/push/python_overhead.py (stub engine, ~1 min) and size the budget before any Joern replay
- [Vulnerabilities over plumbing](vulnerabilities-over-plumbing.md) — maintainer's priority is detection quality; timebox runtime work, report in TP/FP/recall terms
- [Options via menu](options-via-menu.md) — present choices as an AskUserQuestion menu, recommended first
- [Independent eval state](independent-eval-v1-state-2026-09.md) — v1 results + retunes (guards, escapes, gitignore; wrappers reverted twice); v2 population frozen, protocol-v2 run in progress
- [Model calling was broken 2026-09](model-calling-was-broken-2026-09.md) — DeepSeek=LLM, OpenRouter=embeddings; bad model id + OpenRouter-only hunter made every call fail 09-10..28; smoke-test first
- [Dev tokens are tool I/O](dev-tokens-are-tool-io.md) — 90% of dev tokens are heredoc scripts + printed output, not reasoning; scripts into files, terse output, delegate bulk reads
- [Target architecture: ax plane](target-architecture-ax-plane.md) — ax is the plane; HarnessX removed 09-30; S3 memory on RustFS (boto3, no MinIO naming); kube move spec in progress; v2.0.1 published 10-02 (v2.0.0 never released)
- [PHP detection is engine-only](php-detection-is-engine-only.md) — quick PHP rules added 09-30 (low precision, in-sample); engine found the CVEs; PHP dev corpus (pmpro, v1 PHP, MediaWiki/WP Statistics), never v2
- [Learned decisions, not hand-tuning](learned-decisions-not-hand-tuning.md) — 09-30 direction: A/B experiments + DSPy-style AI classifier with local memory (not ML); no more hand rules per miss
- [Gate and commit pitfalls](gate-and-commit-pitfalls.md) — ugrep hangs when backgrounded; empty-$U grep blocks; git add with a missing pathspec stages nothing; NEVER pkill -f a pattern from the Bash tool; training clones are sparse-checkout; a producer failing on every row of whole changes is a producer bug; CI runs pytest twice (container + host), both need the extras + UV_NO_SYNC, sandbox tests skip by cause, env leaks need a session-end probe, read `gh run list --workflow CI --commit <sha>`; per-change loops checkpoint to disk, faulthandler samples replace py-spy without root
- [Samples branch deferred](samples-branch-deferred.md) — moving vulnerable samples off main waits until the engine works; safety-net readiness first
- [Safety net: operational first](safety-net-ready-operational-first.md) — 10-02 priority: honest advisory pre-push on any repo, then M4; kube move paused after groups 1-2
- [Handoff 2026-10-03](handoff-2026-10-03.md) — what is merged/paused at the restart; next: exp-004 paid cache fill (go-ahead), combiner, graph slice
- [Use codex for implementation](use-codex-for-implementation.md) — 10-03 codex MCP; SUPERSEDED 10-14: implementations go to Opus subagents (Agent tool, model opus), Claude gates and commits
- [kube-ax cluster REMOVED](kube-ax-cluster.md) — 12-05: the maintainer removed the kube-ax cluster; older "run on kube/ax" notes are void
- [Evaluation target mismatch](evaluation-target-mismatch.md) — 10-12 STRATEGIC: core problem = unprovable attacker-reachability (trust boundary outside the changed library code); chosen bet = FIX EVAL TARGET FIRST (re-aim benchmark at application repos where reachability is in-repo) before building a prover or going advisory-with-conditions; pool-p1 is library-heavy; classify app vs library then re-measure
