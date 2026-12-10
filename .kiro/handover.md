# Handover -- 2026-12-10

One page. The plan in force is the top section of `.kiro/steering/roadmap.md`; where this page and the
roadmap differ, the roadmap wins. An untracked `handover-2026-12-08.md` is beside this file, but the
maintainer has not confirmed that it should travel with git. `handover-2026-11-29.md` is tracked. The handover of 2026-11-30 is in git history
(`git show 22d0cccb:.kiro/handover.md`).

## The line of work

One line until it is read: **the driver** (`.kiro/specs/dspy-driver/`), the model-driven hunter in
`src/openultrasast/hunt/`. Stage one wires the access-control prover's trace and Joern's results into it
and measures the result by example: E0 (no model call), then E1 (paid, ceiling 10 USD).

The correction turn in force (rule 12 of `.kiro/steering/detection-quality.md`): lever task 4.4,
measurement the E0 pair of task 4.5. The number is the covered examples per family (ready at four of
five), read with the count of ordinary changes that received a flow and, for each covered path example,
whether its fixing revision still receives one.

## The last number

E0 run 1, 2026-12-07 (stamp 5d2b29e0, commit 79597db8, 12,347 s, 191 engine processes, exit 0). Record:
`$HOME/.cache/ousast-e0/run1-complete/out1/` (e0-report.md, e0-record.json, rows/). No run since.

| family | covered by any annotation | trace | Joern | readiness |
|---|---|---|---|---|
| access control | 2 of 5 | 2 | 1 | not ready |
| path | 0 of 5 | - | 0 | not ready |

Ready means four of five. Joern rows: 39 stored, 9 engine exit 1 and 8 timeouts (all memory or time limits
of this 5 GB host), 4 Markdown files, 1 TSX parse error. The run-2 half of the pair was stopped at 20 of 30
(the error of the 2026-12-07 session, recorded in tasks.md); no second-run statement exists. Diagnosis:
`$HOME/.cache/ousast-e0/diagnosis/`. It led to task 4.4 (Amendments 17 and 18).

## State

Updated on 2026-12-10: task 4.4 passed its component reviews, independent integration and spec-coverage
reviews, rebuilt-image suite and fresh parent completion gate. The task is ticked and ready for its one
scoped commit and push.

- Task 4.4's base was main = origin/main = `22d0cccb`; this page travels in the task 4.4 commit. Ticked in
  tasks.md: 1.1, 1.2, 2.1-2.9, 3.1, 3.2, 3.4, 4.1, 4.3, 4.4. Open: 3.3, 4.2 (closes with 4.5), 4.5,
  5.1, 5.2, 6.
- Spec amendments pushed on 2026-12-08: 19 (`652933c3`), 20 (`b36f4c23`), 21 (`22d0cccb`). Amendment 22
  and the previously missing `engine_killed`, out-of-memory and trace-span text are written and uncommitted.
- **Task 4.4 is complete and uncommitted** in the protected working tree; do not stash or check out. Five parts:

| part | what | state |
|---|---|---|
| (a) | route-handler parameters as taint sources, producer request only | approved (Amendment 22 re-review) |
| (b) | failed builds and queries name the real cause from one call; nothing failed stored | approved (review 3) |
| (c) | the trace states the prover's real reason, positive facts only (Amendment 21) | approved (review 8) |
| (d) | stamp v2, E0 operations, compare, fix-revision check, ordinary-flow count | approved after a one-line fix by the implementer (module list derived from disk) |
| (e) | static import closure in the cache key | approved |

- Part (c), review 8 (records `$HOME/.cache/ousast-e0/records-2026-12-10/r44c8/`): approved. Each trace hop
  now records `(path, start_line, end_line)`; the producer requires that exact identity at the same hop
  index, keeps the call or operation line check, and refuses a hop whose parser function shares its name
  or lines in its file. The three review-7 fixtures are in the tree. Independent fresh-source Q02 and Q06
  mutants were killed with their import paths proved. The implementer, reviewer and parent each ran the
  focused suite; the parent's current-state gate read four nonempty files and passed 270 tests, Ruff and
  mypy.
- Part (a), Amendment 22 re-review: approved. The shared FastAPI framework row and semantic route fact are
  gone; a validated producer-owned table supplies the Python hunter request and its cache identity. The
  parent gate read every changed input, passed 169 targeted tests, Ruff and mypy, and built a wheel and
  source distribution that each contain the nonempty Python loader and TOML table. Repository labels and
  the frozen benchmark request have tests showing no FastAPI side effect.
- Part (c) history in one line: seven reviews; every negative the trace stated ("operation not
  recognised", "no entry recognised") was refuted on a common code shape, so the maintainer decided
  positive statements only (Amendment 21). On the book this part changes one visible thing: trigger.dev's
  trace goes from 7 to the 1 of the asked file. Trace coverage stays 2 of 5.
- **In-image suite**: the final image `openultrasast:dev` =
  `8a30ca6d979975513cec8ff6af598e36a43968e092a8c9a057fd7841c3ace3dc` was built on 2026-12-10. Its
  stamp is `b5332bc27cf3d1fd410a8e5633cab24514ca6867b2a69fc4bd6ddd75fc1252e5`; the code digest is
  `2fa5dac99957c763463cc9cbbe0a3f63bc83d0549ff32fc3424a2164fcc5f59e`. The harness proved its five
  inputs nonempty, and the final suite passed 32 tests with 274 deselected in 2,264.12 s. Record:
  `$HOME/.cache/ousast-e0/records-2026-12-10/e0c-final/`; `status.txt` ends in `done`, with build,
  inspect and suite statuses all zero.
- **CI root fixture**: fixed in the task 4.4 working tree. The test now makes `os.access` refuse only the
  target `NOTES.md` read and delegates every other access check. The exact parametrized function passed
  12 cases as the normal user and 12 as UID 0; the full driver file passed 43 tests. A fresh reviewer and
  the parent gate approved it. The fix remains uncommitted, so origin/main stays red until the 4.4 push.
- **Integration validation**: GO. The boundary lane passed 280 focused tests. The spec-coverage lane's
  three documentation findings were fixed, independently approved and revalidated. The strict non-Docker
  suite passed 8,148 tests with 49 skips and 32 Docker deselections in 5,640.45 s. All 53 sandbox tests
  passed after the host instrument exposed its resolved uv Python and Chromium paths. Ruff, mypy,
  compileall, CLI boot, detection, map and pair gates passed; the final-image record and all inspected
  inputs were nonempty.

## Next, in order

0. **Done 2026-12-10:** copied the records of 2026-12-08 out of `/tmp` (the `r44*`, `t44*`, `d44c4`
   and `e0c` directories) to `$HOME/.cache/ousast-e0/records-2026-12-08/`. The source and copy each hold
   30 directories, 52,548 regular files and 295,994,869 logical bytes; a privileged byte comparison,
   needed for the mode-000 fixture in `r44c3`, reported no difference.
1. **Done 2026-12-10:** task 4.4 integration validation returned GO, the fresh completion gate passed and
   task 4.4 is ticked.
2. Commit task 4.4's exact paths and push it (standing word: approved and verified tasks through E0). Do
   not include the unconfirmed `handover-2026-12-08.md`.
3. Task 4.5: the pair of E0 runs on the final image. Before touching any run, read `date` and `prep.txt`.
   Update `$HOME/.cache/ousast-e0/run.sh` for the new image and stamp
   (`python -m benchmarks.driver.image_stamp show`), plain `docker run --network none --memory 4g -w /app`,
   and a separate `--out` per run in new directories (`out1` and `out2` hold run 1 and the stopped run 2).
   Each run is about 3.5 h plus one engine build per covered path example (fix-revision check). Before
   starting, ask the maintainer whether the host can be kept otherwise idle; that condition is not yet
   confirmed. It matters because 17 of 62 Joern rows failed with exit 1 or a timeout in run 1, and load
   would change which ones fail. Compare with `python -m benchmarks.driver.e0_compare RUN1 RUN2`; publish
   the record; close 4.2.
4. Task 3.3 (page and rerun commands).
5. After the E0 pair, implement each of the six selected small fixes test-first in its own commit, and
   revisit the 300-second query limit as work. The other three earlier points remain recorded only.
6. **Ask the maintainer before anything on E1** (5.1, 5.2): it spends money. E1 stays deferred until a
   family reaches four of five; ask again with the numbers of the E0 pair.

## Decisions recorded 2026-12-10

- E1 remains deferred until a family reaches four of five. If the E0 pair leaves neither family ready,
  route the missing coverage to `engine-change-scoped-analysis`; ask again with the pair's numbers before
  any E1 work, including 5.1.
- Preserve the frozen shared instrument: FastAPI registrars belong to a producer-specific table, not the
  shared framework or semantic ruleset. Part (a) was reworked and re-reviewed on that basis.
- Accept the present `call unresolved` statement. List its weak rows in the E0 record; receiver-aware
  member-call matching belongs to engine work.
- All six small items are selected as work. Each receives a test first and its own commit after the E0
  pair: inherited exit status, empty PHP remainder graph reuse, clean two-shard PHP cause, malformed
  record exit 2, head/fix session labels, and refused-file handling in `prove_change`.
- The root-safe CI fixture fix belongs in the task 4.4 commit.
- Of the four earlier points, only the 300-second query limit becomes work. Function-not-found caching,
  Markdown rows and import-closure breadth remain recorded without opening work.
- The revised order on this page is confirmed. Tracking `handover-2026-12-08.md` and keeping the host
  otherwise idle during the E0 pair remain unconfirmed; do not infer either choice.

A record, not a choice: the prover keeps only the last of two same-name functions in a file, and the IR
names a call on a call's result after the inner call (`cst._callee_name`, shared with the scan). The
remediation of part (c) refuses a hop whose function shares its name in its file; the rest is engine work.

## Where the records are

- Kept on disk: `$HOME/.cache/ousast-e0/` (E0 run 1, run-2 log, diagnosis, `run.sh`, and the copied
  2026-12-08 review and implementation records under `records-2026-12-08/`).
- The source records remain under `/tmp/claude-1000/s/218986303257/scratchpad/`; they are volatile and
  are no longer the record location named by this page.

## This machine

Rootless podman as `docker` (keep-id set), 5 GB RAM: one engine container at a time. `TMPDIR` on disk
(`$HOME/.cache/ousast-tmp`). `UV_NO_SYNC=1 uv run python -m pytest ... -m "not docker"`. In the image
`bash -c`, never `bash -lc`. Never `pkill -f`. No `git stash/checkout/restore` while agents work.

## Rules that bind

- Before any work: name the line it is on and the number it moves. If there is none, it is plumbing and
  needs the maintainer's word.
- Admission and evaluation populations never train and are never read by the driver work.
- A zero proves its instrument: bytes read, exit status, in the shipped image.
- Both API keys unset unless a paid run is in progress. Never print `.env`. Never scan this working tree.
- Work on main. Commit and push on the maintainer's word. ASCII and plain English in written files.
