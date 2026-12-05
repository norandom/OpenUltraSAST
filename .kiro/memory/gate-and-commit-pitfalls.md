---
name: gate-and-commit-pitfalls
description: "Three ways a \"green\" gate or a commit silently went wrong in this repo (ugrep hangs when backgrounded, empty-$U grep reads stdin, git add with a missing pathspec stages nothing) and the recipe that avoids them"
metadata:
  node_type: memory
  type: project
  originSessionId: 1557cefe-d640-416d-91e7-f334cc5e8a9b
  modified: 2026-10-13T19:40:03.716Z
---

Observed 2026-10-02 while releasing v2.0.0:

1. **A full pytest run hangs for hours when the harness moves the command to the background.** A test shells out
   to `grep`, which is `ugrep` on this host; after reparenting it waits on a socket forever at load ~0. `< /dev/null`
   alone did not prevent it. Recipe: run gates detached from the start (`nohup setsid gate.sh`, result to a file,
   poll for a done-marker), never as a long foreground command that may be backgrounded mid-run.
2. **`grep -l pattern $U` with an empty `$U` reads stdin and blocks.** Guard every such call with `[ -n "$U" ]`.
3. **`git add -A a b c` aborts entirely when one pathspec no longer exists** (the directory just moved). The
   earlier `git mv` was already staged, so the commit looked complete while seven edits stayed unstaged, and the
   next merge was refused as a dirty tree. Recipe: `git add` existing paths only, then check `git diff --cached
   --stat` (not `git status | wc -l`, which counts unstaged changes too) before committing.

4. **The local gate checked less than CI.** gate.sh ran ruff on `src tests`; CI and release.yml run `ruff format --check .` and `ruff check .` over the whole repo. Eight benchmark scripts drifted, CI was red for ~19 pushes and the v2.0.0 release job stopped before building (tag existed, no GitHub release). Recipe: the local gate mirrors the CI commands exactly (whole tree); after a push, read `gh run list` before saying "released".

5. **Never commit a measurement record without the gate.** 2026-10-04 I pushed the Joern leak-audit record directly; its per-file evidence named spent population v1/v2 repositories, which the reserved-repository guard forbids anywhere outside benchmarks/independent/ (the guard covers ALL population-v*.toml, not only v3). Records must carry counts and digests, never repo URLs. Check a guard hit by counting per population file without printing names.

6. **Long runs die of memory, not bugs, on this 7.7 GB VM.** 2026-10-05: the unseen sourcing run was killed 4 times (exit 143/137) because it grew to 4.6 GB RSS 40-80 s after start. Before declaring a long run started, sample its RSS for ~2 minutes; a wrapper loop must treat 137/143 as 'investigate', not 'retry forever'. Also: `pgrep -f pattern` matched my own shell again (guarded rm skipped) -- use `ps -eo args | awk '$1 ~ /python/ && /pattern/'`.

7. **`pkill -f <pattern>` from the Bash tool kills the tool's own shell (exit 144) and whatever else carries the pattern.** 2026-10-13, three times: the pattern sat in the same command line (a sed on the same filename), and once it also took a detached freeze and its waiter. Recipe: kill by pid only, from a script file (`for pid in $(pgrep -f "python $H/x.py"); do kill $pid; done`), never a pattern typed into the tool's command.

8. **Training clones under ~/ousast-results/valid/train/hist are sparse-checkout (pattern `/__worktree_emptied_for_disk__`, `extensions.worktreeConfig=true`); a `git worktree add` from them inherits it and has one file.** Every producer then fails `FileNotFoundError` with bytes_read 0, which reads like "no features". `hunt.runner._full_checkout` disables it in the worktree; any new checkout path must do the same and gate on provenance (a producer failing on every row saw an unread tree).

9. **150 feature-table rows read as `empty_source` with a plausible screen printed under them (2026-10-13).** Not the checkout: the source producer's entry-point scan read every product file, one empty file raised, the exception escaped the cached property and failed the producer on every row of the change (and re-read the tree per row). A producer failing on all rows of whole changes, while the same files read fine by hand, is a producer bug, not disk or concurrency. Guards now: `_full_checkout` proves `git status` clean; the table script cross-checks unread rows against `git cat-file -s` and refuses; empty product files are skipped.

10. **CI was red for 40 pushes (2026-10-13/14) and nobody read it.** Three layers failed in turn: `ruff format --check .` over the whole tree (29 drifted files), lint in four scratch measurement scripts, then `mypy src/openultrasast` (66 errors from Codex deliveries gated with ruff + pytest only). The gate before every commit is exactly CI's: `ruff format --check . && ruff check . && python -m mypy src/openultrasast && pytest`; a Codex delivery is not accepted without mypy; after every push read `gh run list` and the failed log (`gh run view <id> --log-failed`, strip escape codes).

11. **"CI green" must name the CI workflow, and the workflow runs pytest twice (2026-10-14).** I reported success from the "Task base image" job while the CI workflow was red. The workflow runs pytest in the dagger container AND on the runner host (ci.yml `checks` job); both must sync `--extra hunt --extra semantic`, and `uv run` re-syncs the environment to the lockfile's default extras unless `UV_NO_SYNC=1`. Tests that need bubblewrap carry `@pytest.mark.sandbox` and skip by cause where the isolation preflight fails (conftest). A benchmark `main()` that writes `os.environ` (engine_trace: GIT_NO_LAZY_FETCH) leaks across tests; git >= 2.44 honours it, the local 2.43 does not, so prove env leaks with a session-end probe, not by a local pass. Check a run with `gh run list --workflow CI --commit <sha>`.

12. **A long run that keeps everything in memory loses everything when one input is pathological (2026-10-14).** The second access-control screen spun 2h20m at 99% CPU on one ordinary change: a Next.js build commit with 3 MB one-line minified bundles; `source.ranges_from_ir` ran two regex scans of the whole line once per function (12,355 functions), and 422 finished changes sat only in memory. Diagnose without root: no py-spy (ptrace_scope 1), so reproduce the one change in a scratch script with `faulthandler.dump_traceback_later(60, repeat=True)`; two samples named the frame. Recipe: any per-change loop over a pool writes rows and a log entry per change (rows first, entry last) and resumes by skipping logged ids; candidate enumeration leaves out build output (`source.generated_reason`); never let a per-item heuristic scan a whole line per item.

13. **An "invalid request" from the model at zero cost on every change with more than two rows is prompt size, and the row that carries it is the instrument (2026-10-14).** The DSPy arm failed `LMInvalidRequestError` on 5 of 7 changes of the second pool; each screen row carried the whole repository's entry-point list (8190 records, 1.5 MB per seatunnel row; the table weighed 814 MB) and the first pool's arm had lost 11 changes the same way unnoticed. Measure bytes per row by column before an arm runs (`len(json.dumps(v))` per key over the table); a per-row input must be scoped to the row (now: entry points in the file or a caller's file).

14. **A "frozen export" is frozen only if the package is imported from it (2026-10-14).** I ran a pool measurement from `git archive HEAD` with `PYTHONPATH=<export>` and `python -m benchmarks...`: the `benchmarks` package came from the export but `openultrasast` came from the editable install, the live checkout Codex was editing, and 481 of 483 records failed with `ObligationFactsError` from half-written facts. Recipe: `PYTHONPATH=<export>/src:<export>` and prove it with `python -c "import openultrasast; print(openultrasast.__file__)"` before the run; also never gate through `cmd | tail -1 && ...` (the pipe's status is tail's; CI caught an unformatted file that way the same day).

**How to apply:** gate.sh in the session scratchpad is the detached pattern; verify staged content before every
commit; count real failures by pytest's own exit code, never by a pipe's. See [[freeze-source-for-long-runs]].

**GitHub Actions job "cancelled" with 0 steps** (seen twice 2026-10-05 on engine-image.yml dispatches): the
check-run annotation says "The job was not acquired by Runner of type hosted even after multiple attempts" --
hosted-runner capacity, not the workflow. Read it with
`gh api repos/<owner>/<repo>/check-runs/<job_id>/annotations`; re-dispatch after a few minutes.
