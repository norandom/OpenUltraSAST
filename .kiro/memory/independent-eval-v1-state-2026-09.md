---
name: independent-eval-v1-state-2026-09
description: "Independent population v1 evaluation — failed every M4 gate; causes of zero completion and of the misses, what was fixed, what is open"
metadata:
  node_type: memory
  type: project
  originSessionId: c09e30b2-39a4-4564-bc31-6ea71ffaa198
  modified: 2026-09-25T09:32:07.729Z
---

Population v1 (benchmarks/independent/, 11 cases, frozen, protocol-v1 pre-registered) was evaluated 2026-09-24
(results-v1.json, commit 98e8dcd): recall 1/11, sampled precision 1/12, completion near zero. Every change after
that is a RETUNE and must be qualified on a new untouched population (v2), never on v1.

Zero completion causes, found 2026-09-25:
- A (fixed, dbcb230): census gap naming missing files demoted the whole language partition; now only questions
  about those files. Exploratory rescan: mongo-express 0→36/40, Ultimate Member 76→161/303, OpenCVE 14→17/27.
- B (fixed, 65dcb46 + 3358631): symlink/unsupported-language/unparsed/TypeScript gaps owned by their paths or
  language. alerta 0→260/261, wger 0→20/20 (pruning now active), YesWiki 0→1128.
- Enumeration bug (fixed, dfc5e71): `.gitignore` negations were dropped and fnmatch `*` crossed `/`; YesWiki's
  `tools/*`+`!tools/bazar` hid 583 files incl. the sink. Now git semantics, tracked files never ignored.
- C (open): phpMyFAQ all PHP queries `query_failed`; Saltcorn overlay crash, no question asked.
- Mockoon: `typescript_property_support_unvalidated` repo-wide — legitimate until TypeScript is validated.

Answered-but-missed after A, fixed 2026-09-25 (all exploratory -- retunes):
- mongo-express: Node `vm.runInNewContext` etc. added as CWE-95 sinks (ec3d145) -> detected. Same commit: a `-` in
  a methodFullName is part of an npm package name (`mongodb-query-parser` matched sink `query`).
- OpenCVE: Django sources added + `prefix_fixes_origin`/`origin_anchors` destination rule (562b670); 3 false
  redirects gone, SSRF still missed -- needs registry dispatch `REGISTRY.get(t)(extras).run()` (engine gap).
- Ultimate Member: `esc_sql` & co are `quoted_only` escapes; object-detour splicing; field join uses the
  quote-aware check (949977c) -> detected. Fixed pin still alerts: allowlist fixes (`in_array(..)?$v:'ASC'`,
  `in_array` guard) are not modelled. Joern's path choice for the row flickers run to run (2/4); the field
  join is the deterministic route.
- p12 (949977c) and p13 (3358631): all recall pins identical; PMPro 17 then 18 -- the +1
  (memberorder.php:1633 cancel, source $this->gateway) is FALSE and most likely engine path flicker.
- wger: detected (request.GET); fixed pin still alerts -- validator guard `url_has_allowed_host_and_scheme`
  not modelled (also found: `request.get` substring-matched `request.get_host`, fixed in 3358631).
- Guards implemented (03f2ce7, 69d4a86, 63460f8): `guard = true` sanitizer facts (in_array, Django
  url_has_allowed_host_and_scheme); branch / failure-exit-or-overwrite (dominating) / ternary arm; judged at the
  flow end AND at assignment targets on the path; only argument 1 (the tested value). wger + UM fixed pins now
  clean; WP Statistics export_data x2 (real allowlist) correctly dropped. PMPro functions.php:906 comes and goes
  between runs independent of these changes (literal needles in `||` chains cannot match) -- flicker.
- Sink wrappers attempt 2026-09-26 (54c9dfc, REVERTED in c7e3a05): structural param->sink summaries,
  3 levels, name-resolved. Unit tests passed, but p16 pins: MW WP Form 3->60, WP Statistics 16->40, PMPro
  16->65 (20 in bundled Braintree/Stripe) with completion 390/1189, YesWiki completion 2798->216. Unordered
  "any assignment mentions the param" + no vendored-lib notion + cascading by name. A redo must be dataflow-
  confirmed, level-1, exclude bundled libs, and must not change which regions look sink-bearing (pruning).
- Wrappers v2 (cc885f0, REVERTED): dataflow-confirmed, 1 level, no bundled libs, flow pass only. Still failed
  the +2 bar: WP Statistics 16->31, PMPro 16->26 with completion 378->103 (per-portion confirmation cost).
  Needs once-per-scan summaries that carry the wrapper's internal sanitisation -- a design task, not a patch.
- (historical) Three fixed-side alerts shared one cause: guards/allowlists (UM in_array, wger url_has_allowed_host_and_scheme,
  Signal K validation). alerta + YesWiki share another: project-local sink wrappers (DbService::query ->
  mysqli_query) and DI-injected receivers; alerta also flows through pyparsing + implicit __repr__.
- Protocol-v1 credits only findings in fix-changed files; a correct report at a wrapper's sink line elsewhere
  does not count. Consider for protocol v2.

Exploratory rescans live in ~/ousast-results/independent-v1-explore-A/. Related: [[vulnerabilities-over-plumbing]],
[[reopen-a-zero-result]], [[freeze-source-for-long-runs]].

Population v2 (2026-09-26): 17 cases reserved c64e37e, frozen 21634cc, protocol-v2 + runner a75b9f6 (declared
`sites` credited; vulnerable and fixed pins scanned twice, detection needs both runs). Run launched detached from
frozen a75b9f6: `evaluate.py run --population population-v2.toml`, log ~/ousast-results/independent-v2/run.log,
resumable. Score with `evaluate.py score --population population-v2.toml`. First scan (pgAdmin) was valid (1780
files read) but completed 50/2091 inside the 2400 s deadline. Rule: no analyzer change informed by v2 before its
result is committed; licences marked "verify" unpublished.

v2 run PAUSED 2026-09-27 07:45 for a system restart: 27/102 scans done (pgAdmin, qwed, contextforge, lmdeploy
complete; winml 3/6). Resume (skips finished scans):
  cd ~/Source/OpenUltraSAST && nohup .venv/bin/python benchmarks/independent/evaluate.py run \
    --population population-v2.toml --source /home/mc/ousast-frozen/frozen-a75b9f6-3370788-0 \
    >> ~/ousast-results/independent-v2/run.log 2>&1 &
Open issues at pause: (1) home disk 96% full (4.7 GB free, was 12 GB at launch); growth NOT from the run's own
dirs (<1 GB) -- find it before resuming. (2) lmdeploy: 5 of 6 pins "no question was asked" after retry =
instrument failures, investigate (read-only; no analyzer change before the v2 result is committed). (3) Low
completion on big repos (pgAdmin 307/12580, contextforge 756/13347, winml 2/3071).

v2 RESULT (21adc40, 2026-09-28, analyzer a75b9f6): recall 0/17, precision 0/17 sampled, completion 12%
(13206/108374), fixed alerts 0 (trivial), benign alerts 3, stability 2/100 differ. Real misses, not instrument:
FUXA/GoPay/cct/ReactPress/User-Registration/Directorist answered sink-file questions and found nothing.
Observed causes (post-v2 work may now use them): source vocabulary gaps (PHP filter_input, WP REST $request,
custom get_url_var, Koa ctx.request, FastAPI/NestJS decorated params), JS cross-file require not followed
(FUXA), sink-name collisions (regex match/exec as injection, header() as sink), ORM/SDK-client/argv FPs,
deadline-bound completion on large repos, LMDeploy taint batch fails on all pins (undiagnosed).

Strategy review 5835239 (options A engine-first / B model proposes-engine proves / C narrow); maintainer chose
the hunter experiment. Hunter on v2 (pre-registered 6bfb05f, result c4a0bd8, $8.88): recall 1/17, precision
2/14, 16 benign, 73% run-to-run instability. DECISIVE: the ranker's top-20 held the vulnerable file in 1/17
cases and the hunter detected that one -> scope selection is the shared bottleneck, not (only) the model.
FUXA + 3 Directorist pins: DeepSeek HTTP 400 on every hunt (undiagnosed). score_v2 now family-filters the pool
and benign alerts (engine result unchanged). Pre-push's real scope is the developer's change; v2 records lack
the vulnerability-introducing commit (derivable by blaming the fix's old-side lines).

Source-only selection (maintainer: no git history/meta; "keep it source only"): on v2, the declared vulnerable
function lands in scope for ranker top-20 1/17, vocabulary sink-first 2/17 (83cca98), MODEL-classified sinks
15/17 (05d5699 script, result 2026-09-28, $14.42, 4,762 candidates, 3-1037 per repo). The vocabulary misses
wp_redirect, download_url, spawn, ky, Session.get, parse_expr, Jinja render, Mongo find, createQuery, TypeORM
templates, CORSMiddleware. Next stage needed: decide which candidates are attacker-fed and unguarded.

Token efficiency (2026-09-29, maintainer asked for a strategy first): measured on 180 verified pgAdmin
candidates, stage-2 verification is $0.0139/candidate = 90% of spend (stage-1 classification $0.001/chunk).
Levers ranked: (1) free data_origin triage in stage 1, (2) per-file batching (~5 candidates/file), (3) adaptive
steps 3->6, (4) context-first message order for DeepSeek prefix cache (1/30 price), (5) smaller tool payloads.
Maintainer chose 3+4 only -> 041d871 (+ 66fa08c account-error stop, flags in the next commit). Target ~3-4x.
BLOCKED on DeepSeek credit (402). Validation when credit returns (~$1.5):
  verify_sinks.py --results-suffix check --declared-sites-only --budget-usd 2
  verify_sinks.py --results-suffix check --only pgadmin-maintenance-sqli --candidates-from \
      ~/ousast-results/independent-v2-verified/scans/pgadmin-maintenance-sqli--vulnerable_a.jsonl --budget-usd 3
then compare findings per site and usd/candidate vs the stored jsonl (15 findings, $2.51/180); then resume the
full run: verify_sinks.py --budget-usd 70 (resumes; only unverified candidates are asked).

Verifier known-answer check 2026-09-29 (verifier-check-2026-09-29.json): declared sites 11/15 confirmed (8 at 3
steps, +3 at 6; misses winml/fuxa/budibase/froxlor). Restart escalation = +45% cost (88% escalate) -> defaults
now 6 steps, no escalation. Cache order lever: no per-call change ($0.002/call; prefix already cached, 56%).
KEY: verdicts on borderline candidates flicker -- 180 pgAdmin candidates twice: 15 vs 13 flagged, 2 in common;
declared sites stable. Precision needs agreement across runs / second judgement. Real cost levers remain
stage-1 triage + per-file batching (declined so far). Full run not yet resumed.

verify_batched.py (triage per file + per-file 6-step hunts + 2-pass agreement), validation 2026-09-29
(verifier-batched-check-2026-09-29.json): declared sites 16/20 agreed = 12/15 candidate cases (budibase, froxlor
new; unleash/fuxa 1-of-2 passes; winml triaged "constant" -- config family needs its own question); flickering
pgAdmin 26 -> 9 stable / 4 disputed / 13 quiet; $0.022 per candidate for TWO passes (old design $0.033). Full
17-case run not yet done; est. $40-60. The 9 stable pgAdmin positives are unadjudicated.

Full batched run 2026-09-29: STOPPED on DeepSeek 402 after $23.36 -- 7 cases complete (pgadmin $8.9, qwed,
contextforge, lmdeploy, winml, reactpress, fuxa), budibase 143/204 files kept, 9 cases not started. Resume:
  verify_batched.py --budget-usd 60   (per-file resumable; results in ~/ousast-results/independent-v2-batched)
then: verify_batched.py --fixed (agreed candidates at fixed pins), score_batched.py, adjudicate every-third
sample. pgAdmin: 126 agreed / 238 disputed of 875 kept -- precision is the open question; contextforge and
fuxa were agreed in the validation run but only disputed in the full run (2-pass agreement itself varies).
Estimated remaining spend ~$30 + ~$5 fixed rechecks.

STOPPED 2026-09-29 by the maintainer ("stop here and write up") -- results-v2-model-pipeline.json + strategy
review section 7. 7/17 cases run: recall 4/7 (+2 one-pass), pgAdmin spot check 3 true-privileged / 2 false with
self-contradicting rationales. Next if resumed: a no-tools judge over agreed findings (rationale+code), a
config-family question for config_secrets, 2-of-3 passes, fixed-pin rechecks; then population v3 + protocol v3.
Account balance is empty (402); ~$40 needed to finish v2 exploratory.

DIRECTION 2026-09-29 (maintainer: "ax is important", "service design like Kubernetes at an AI level"):
adopt google/ax's design (Task/Workspace/Model manifests, reconciler, runner contract) as a spec
`.kiro/specs/ai-service-plane/` (brief 38af0a8); manifests = ax kinds verbatim + our `Run` kind (DAG, artifacts,
budgets); first increment = `repo-facts` + `verify` tasks under a local reconciler, measured on the 46-candidate
set. Script-level pipeline work (verify_*.py) is PAUSED except bug fixes. ax software itself needs K8s +
Agent Substrate, providers google|anthropic only, no DAG/artifacts/budgets -- later deployment target.
