---
name: evaluation-target-mismatch
description: "10-12 GOVERNING PRINCIPLE (maintainer): search-with-proof architecture → there are NO WRONG TARGETS, only WRONG SEARCHING. The near-zero catch was the search failing to annotate the trust boundary per target, not a bad corpus. Fix the SEARCH (per-target LLM annotation source→sink, DSPy-optimised, framework-seeded, proof-arm proves), not the targets/corpus."
metadata:
  node_type: memory
  type: project
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-12T12:02:28.976Z
---

**GOVERNING PRINCIPLE (maintainer, 10-12): "we have a search with proof architecture. there are no wrong targets.
just wrong searching."** Every "target problem" this session — library-heavy pool, exclude libraries, fix the eval
target — was really WRONG SEARCHING: the search never annotated the trust boundary, so it never found the flow or
proved it. Proof: banks (a "library", supposedly a wrong target) returned vulnerable=TRUE the moment the search was
annotated correctly (prompt.name request-derived → path join). The target was never wrong; the search was. DO NOT
filter/curate the corpus by shape. Fix the SEARCH: per-target LLM annotation of source/trust-boundary → engine taint
traces the local source→sink → proof arm proves; DSPy optimises the search/annotation; framework facts seed it; the
dev never annotates. Measure on ALL targets (libraries included) once the search is fixed. The "core problem" and
"fix eval target" framing below is SUPERSEDED by this: the reachability gap is a searching gap, addressable per
target by annotation.

**CORE PROBLEM (named 2026-10-12 after the engine-on pilot + hunter runs):** the tool can SPOT dangerous
operations but cannot establish they are ATTACKER-REACHABLE, because the trust boundary almost always lives
OUTSIDE the changed code — in the caller / consuming application — which a change-scoped scan of a repo in
isolation cannot see. The project correctly refuses unproven alarms, so every real spot collapses to a
`suspicion` that is unsafe to surface, and recall → ~0. Not blindness (the LLM spotted graphiti + bedrock's
region); unprovable reachability. Cost, latency, the engine "wall", even half the corpus labels all turned out
NOT to be the core problem.

**Evidence chain:** banks/bedrock untrusted source = a library public-API parameter (attacker-control depends on an
absent caller); static engine deliberately won't treat library params as sources (WordPress/PMPro FP flood is the
price of guessing); LLM reasons it dangerous only conditionally; graphiti caught (source locally evident) / bedrock
missed; all hunter findings stuck at `suspicion` (nothing could PROVE reachability).

**STRATEGIC BET CHOSEN: fix the evaluation target first.** Re-aim the benchmark at APPLICATION repos (web routes /
CLI / handlers present, so request→sink is in-repo and reachability is resolvable) instead of library/SDK code. The
pool-p1 is library-heavy ("only 1 app-shaped pair"), so the near-zero catch may be largely a TARGET MISMATCH — a
pre-push hook runs inside a developer's application, not a library in isolation. Cheap + decisive + reframes every
number (incl record 07's floor) BEFORE building a reachability prover or changing the product promise to
advisory-with-conditions (the two deferred bets). Known app-corpus candidates (from 10-07): VAmPI, NodeGoat,
DjanGoat, vibe-py, PMPro.

**EXECUTED + VALIDATED (10-12):** (1) shape classification of 49 public vulns ($0.033): reachability_in_repo only
24% (12/49), 76% pure library; fair subset (app-shaped AND sound) = 5/49 (~10%): graphiti, desktopcommandermcp,
malla, document-merge-service, mcp-remote. record-07's 3/92 is scored against a ~90%-illegitimate denominator. (2)
deep scan on the 5 fair targets: **detection 3/5 vs ~0 on the library-heavy pilot** — graphiti (hunter, Cypher inj),
mcp-remote (hunter, url-scheme inj), dcmcp (ENGINE overlay SSRF, param→outbound.request on readFileFromUrl; the
param-as-source mode fired because an entry point is in-repo). Misses: malla (DOM/template XSS) + dms (Jinja SSTI),
both in families families.toml DOCUMENTS as limited. All hits stop at `suspicion`/`static_corroboration` (none
proven). ~$0.007/repo.

**VERDICT: bet #1 (fix eval target) is NECESSARY + MATERIAL but NOT SUFFICIENT.** The near-zero catch was
substantially a target artifact — on app-shaped repos the engine itself detects (0→3/5). Remaining for release-grade
BLOCK: (a) PROOF-ARM elevation suspicion→proven (now the pivotal gap); (b) family coverage (template XSS/SSTI) + the
DSPy hint loop for misses. The two deferred bets re-enter here: the reachability prover == the proof arm (bet #3);
advisory-with-conditions (bet #2) fits the suspicion-rung reality.

**PROOF-ARM MEASURED on the 3 hits (10-12): push-time lift = 0/3, STRUCTURAL.** Correction: the search arm's
FAMILY_ORACLES (search/demo.py) ≠ families.toml verifier — all 3 hits HAVE a runtime oracle (injection→sql/command,
untrusted_destination→ssrf; so dcmcp IS provable in principle — earlier "unprovable" was a families.toml misread;
deser/access_control/config_secrets have empty→no_oracle). BUT search/verify.verify() needs an AUTHORED runnable
demo (start app on a port, exploit steps, oracle placeholders) + BOTH head/base building OFFLINE (pip --no-index /
npm ci --offline) + a sandbox differential (3/3 affected vs 0/3 safe). The scan/push path reaches only suspicion/
static_corroboration — no code path to exploit_demonstrated, no Coordinator caller from push. So proving is a
per-target offline-build runtime differential that CANNOT run in a pre-push hook (prior per-pair demos mostly
inconclusive on this wiring). Local sandbox exists (isolation_mode=userns); plane supplies the task-boundary dispatcher.

**FORK RESOLVED: proof/BLOCK is an ASYNC lane (CI/plane/triage with authored demos) = bet #3; the honest PRE-PUSH
product is advisory-with-conditions = bet #2 (surface corroborated suspicions, dev/agent is the reachability oracle).
Bet #1 (fix eval target) already done + validated.**

**THE LEVER IS LLM STEER PER TARGET BY ANNOTATION — NOT corpus selection (maintainer correction 10-12: "no, llm
steer per target; the llm has the capability to annotate").** I first misread "target steering" as corpus selection
(pick app-shaped repos). WRONG. The LLM steers EACH TARGET by ANNOTATING it — supplying the trust-boundary/source
annotation the static engine is missing. Key realization: banks' whole flow `prompt.name(param)→path-join→open()`
is ALREADY in-repo; what was missing was the ANNOTATION that `prompt.name` is an untrusted source. The static engine
refuses to treat library params as sources (WordPress FP fear), the dev won't (zero-annotation), hardcoding facts is
brittle — so the LLM annotates it, per target, and the engine then traces the LOCAL source→sink flow it couldn't.
**This dissolves the library-vs-app target problem: libraries ARE analyzable once the LLM annotates the trust
boundary; excluding library targets was the wrong instinct.** Detection architecture: engine ranks region → LLM
ANNOTATES the trust boundary/source(s) for that region (per target) → engine taint traces from the LLM-annotated
source to the sink → flow (+ async proof) → finding. DSPy optimises the annotation signature; framework knowledge
(ruleset/semantic/*.toml) seeds it where it exists; the dev never annotates. This is "#2 guided by #1" at the
per-target annotation level (earlier called LLM-guided-source mode). Eval-target shape still matters only for
MEASUREMENT honesty (sound labels), NOT for what's analyzable. Next: build the per-target LLM annotation→taint-trace
loop (DSPy), seed from framework facts, measure catch/FP+proof on the sound targets (incl the library ones like
banks/bedrock now back in scope). Artifacts: 2026-10-12-{pool-p1-shape-classification,hunter-fair-targets}/; brief
PROOF-ARM MEASUREMENT.

**BANKS FIXED-SEARCH MVP — NOW MEASURED (10-12), not just asserted.** `benchmarks/measurements/2026-10-12-banks-fixed-search-mvp/`.
Same CPG, only the search changes: baseline (shipped path spec, parameter_sources=False) resolves 0 `prompt→write_text`
flows (5 rows, all census/evidence sink=None); fixed search (parameter_sources=True + write_text/read_text added to
path sinks) resolves `prompt → path-join → prompt_file.write_text(prompt.raw)` in from_prompt_path (source=prompt) +
a write_text sink in _scan. First MEASURED instance of "#2 guided by #1" closing on an unseen target; the fix needed
exactly 2 annotations (param-source + file-write sink) — the inputs the DSPy steer must learn. Caveat: one row shows
source=path not prompt (param-source fires broadly → precision knob); this is a TRACE not runtime proof.
**INSTRUMENT BUG FILED** (`.kiro/specs/engine-change-scoped-analysis/bugs/taint-sc-single-query-signature-skew.md`):
the single-query `cpg.run("taint", request_params(...))` path is DEAD — request_params emits 5 keys (guards,
fixedOrigin, originAnchors, quotedSanitizers, fieldParameterSources) absent from taint.sc's `exec` signature; BOTH
single-query sub-routes (CLI `--param`, session named-arg) reject them, returning None=silent-zero. The batch path
(run_batch→requestsFile JSON) tolerates them (parses JSON itself), which is why pilot scans ran + the MVP used it.
Blast radius: scan_region→taint_verdict + pair-path verdict()/verdicts(); push/scan batch route UNAFFECTED; open
question = enumerate which production paths hit single-query taint. First MVP returned 0/0 = instrument failure (caught
per AGENTS.md rule), NOT a result.

[[learned-decisions-not-hand-tuning]] [[php-detection-is-engine-only]] [[search-with-proof-direction]]
[[goal-is-unseen-repo-generalisation]] [[engine-arm-fixed-overhead-wall]] [[search-with-proof-direction]]
[[corpus-defects-blocking-measurement]]
