---
name: valid-detection-benchmark
description: "2026-10-12 decision: the frozen SZZ-labeled pool is NOT a valid benchmark and is retired; no catch/FP number from it is quoted. A valid benchmark uses sound labels (from the fix, not SZZ), app-shaped verified positives, ordinary negatives, unseen repos, the whole tool, and standard metrics (recall, false-positive rate / false alarms per 100 pushes, precision, exploit-verified findings)."
metadata:
  node_type: memory
  type: project
  originSessionId: c04641ae-d98a-4e8b-a833-a9c0fbc421c7
  modified: 2026-10-13T06:35:08.983Z
---

Maintainer call 2026-10-12: the frozen SZZ pool (pool-p1) is not a valid benchmark and the current approach is
not feasible. Why: SZZ guesses the vuln-introducing commit by blaming the last line the fix touched, so it puts
the vulnerability in the wrong place about half the time (audit: path 1/7, output_encoding 1/8 sound); and ~76%
of entries are library-internal, so reachability is not in-repo. Any catch/false-alarm number from it (record
07's "3/92") is noise. **Stop quoting it. It is not a release gate.**

A valid benchmark (brief: `.kiro/specs/valid-detection-benchmark/brief.md`, supersedes the
`unseen-repo-evaluation` SZZ spec):
- **Positives**: real vulns labelled FROM THE FIX (the code just before the fix, at the file/function it
  changed) so the label is sound by construction, no SZZ. Keep only app-shaped (reachable from an in-repo entry
  point). Verify each (LLM adjudication + human spot-check).
- **Negatives**: ordinary non-fix commits from the same app repos, a set much larger than the positives.
- Measure the WHOLE tool (all tiers on) on UNSEEN repos.
- **Standard metrics (renamed 2026-10-12, the coined names were "very AI")**: recall (true-positive rate);
  false-positive rate reported as false alarms per 100 pushes (not a precision number off a 50/50 set);
  precision; and exploit-verified findings (demonstrated with a working proof of concept, label-free) as the
  gold standard. Old names retired: "catch rate" -> recall, "proved-catch"/"proof rate" -> exploit-verified.

**PILOT BUILT 2026-10-12 (commits 43ef254 spec+modules, 7a636d6 frozen pilot).** 12 verified positives
(fix-site labels, LLM-verified, maintainer-accepted) + 240 negatives, frozen at
`benchmarks/valid/pilot/` (252 changes, digest c866c0e8…); provenance + NOTES in
`benchmarks/measurements/2026-10-12-valid-benchmark-pilot/`. Overnight replay launched 19:51, detached:
`~/ousast-results/valid/pilot/overnight.sh` -> `MORNING.txt`, `scored.json`, `metrics.json` (outside the
repo; copy into the measurement dir when writing up). Resumable if partial.
**KEY FACT (found at record 1): the pre-push hook has NO LLM detection tier.** `push/assistance.py` is
witness SELECTION only (model picks a witness index for already-admitted defects; "cannot contribute … a
finding"). The LLM detection arm = hunter / `ousast scan --mode deep` / `hunter.run_hunter_pool`, a
scan-mode feature, not the push path. So the overnight replay (quick + engine @300 s, credential-free
container) IS the shipped push hook as a developer runs it; its recall is the push-hook recall. Brief R6
("LLM-guided arm on") assumed a tier the push hook lacks. MAINTAINER 2026-10-12: "llm is needed on pre push"
= product requirement (owned by pre-push-safety-net). R6 amended: measure two arms over the same changes,
(a) hook as shipped (quick+engine), (b) hook + hunter arm off-cluster; (b) is the number the tool is held
to, (a)-(b) gap = the pre-push product gap. Hunter runner = spec group 6 (`benchmarks/valid/hunter_arm.py`, commit 9f7ca13).
**Arm (b) gotcha (live diagnostic 2026-10-12):** the tool hunter's `family:` tag is the model's FREE TEXT
(DeepSeek returned `family:readonly-enforcement`, `family:sql-parser`), not a taxonomy id, and titles carry no
CWE, so every arm-(b) defect scored `family: unknown` and `score.catches()` (which needs
finding.family == change.family) could never credit it. The hunter DID land on the labelled file
(`sql-parser.ts:135`). Fix = classify each hunter finding into the closed taxonomy vocabulary with the
decision-engine classifier (`learn.program.classify(prompt, Caller(client, model), families=FAMILY_IDS)`,
`parse_answer` rejects off-list families -> "none"), keep raw hunter family/title/rationale on the defect for
audit, never fall back to the change label. Product follow-up: constrain the hunter prompt's `family` to
FAMILY_IDS (`tool_hunter.py:394`) so scan --mode deep and the push path emit taxonomy families natively.
Second live gotcha (fixed abd82c6): `Caller.ask` reads `client.usage` as a dict, a bare `DeepSeekChatClient`
keeps a list -> ValueError on every classify; `hunter_arm.build_caller` wraps it in `plane.budget.MeteredClient`.
The record's `error` field is the exception TYPE only (a message can carry a key). Night of 2026-10-12: two
detached jobs, `overnight.sh` (arm a: 12 positives then 240 negatives, score, metrics -> MORNING.txt) and
`overnight_b.sh` (arm b: hunter on positives then negatives, then combine with (a), score -> appended to
MORNING.txt). Caveat for the write-up: `combine` keeps classifier-rejected suspicions; add a verdict filter
and report (b) raw vs (b') filtered. **EARLY READ (12 positives, same scorer, no intervals): push hook as
shipped 0/12, hunter 6/12.** The zero is instrument-proven (hook_exit 0, bytes read, head/base verified; engine
finished in 300 s on 4/12). This is the pre-push product gap R6 names: the LLM tier is what catches. Full
numbers with Wilson intervals and false alarms/100 land in `~/ousast-results/valid/pilot/MORNING.txt`. Whole-tool number
= push-hook records + a separate off-cluster hunter arm over the same 252 changes (manifest-level runner
to build, Codex task), combined and rescored. Engine timed out at 300 s on positive #1 (bytebase/dbhub,
TS): report engine_covered rates. See `~/ousast-results/valid/pilot/DEVIATION.txt`.
**MORNING 2026-10-13 (written up in benchmarks/measurements/2026-10-12-valid-benchmark-pilot/NOTES.md):**
arm (b) hunter final over 252: recall 6/12 raw (Wilson 25-75), 5/12 classifier-filtered (verdict=vulnerable);
false alarms 92.5/100 raw, 54.4/100 filtered; precision 2.6% / 3.6%; 1398 suspicions, 5.6 per ordinary push.
Arm (a) push hook at 163/252 (final lands in MORNING.txt ~14:00): recall 0/12, 1 false alarm /149 = 0.7/100,
engine finished in 300 s on 61%. NEITHER meets the 90/10 gate. Two misses are scorer strictness (contentful:
right file, family path vs untrusted_destination; webpack: right file+family, other function). Next product
work: LLM tier on pre-push AND a precision step for the hunter (confidence >=0.7, drop config_secrets noise,
changed-lines only, or proof arm on survivors). DISK gotcha: replay output stores each result twice
(top level + attempt-*/, 30 MB/record) and filled the 121 GB root to 1.1 GB free; dedupe byte-identical
attempt-*/ copies of done records (dedupe_guard.sh in the pilot dir). `combine --keep-verdicts vulnerable`
= the (b') filter (Codex, 2026-10-13). MAINTAINER 10-13: "proof should be a resort to face with certainty.
before our search problem needs to be solved to reduce what we have to proof" = fix hunter PRECISION before
running proof on everything. Sweep (filter_sweep.py in the measurement dir): of 343 'vulnerable' ordinary
suspicions only 93 are within 10 lines of the diff (hunter searches whole changed files, re-reports old code).
Scope-to-diff + conf>=0.8 + drop config_secrets: 5/12 recall kept, 8.8 FA/100 (in-sample, 12 positives).
Exact-line scope kills recall on this benchmark (head = pre-fix code; fixes ADD lines) but is honest on a
real push. Next product step: scope the hunter/LLM tier to the change, then proof on survivors.
Lane gotchas learned: (1) the replay image `ousast-replay-task@sha256:a24fd03c…` may sit on the host as a
DANGLING image after a rebuild; `inspect` by digest says missing but `docker pull` by digest re-links it with
no download, so never prune it; (2) declare the MEASURED unpacked size to `--docker-image-bytes`
(3608729816), the old 6 GB bound fails the free-space preflight on this 95%-full disk; (3) positive parent
must be `fix^1` read from git with a depth-2 fetch (pool's `parent` field is not always it); (4)
`build_used()` counts `measurements/` and `populations/` as used, which flags the eval repos via my own
analysis outputs (circular): run the held-out guard on training labels only (pairs, pointers, harvest,
units, sweep); (5) scratchpad scripts need `PYTHONPATH=<repo>`.

Also 2026-10-12: write all docs, commit messages, comments and chat in plain English (ran the humanizer rules
over roadmap + README + the two active briefs via codex, commit b08f372). This is the in-sample fixture gate's
([[openultrasast-detection-goal]]) unseen-generalization counterpart. Supersedes the SZZ framing in
[[g0-pool-frozen-baseline-blocked]] and [[evaluation-target-mismatch]].
