---
name: freeze-source-for-long-runs
description: Long docker measurement runs mount src live, so mid-run edits leak in; freeze a git archive first
metadata:
  type: project
---

Every long measurement run in this project (census, transfer replay, probes) is launched as
`docker run ... -v "$PWD/src:/app/src:ro" ...` — a LIVE mount. Edits committed during a multi-hour
run are picked up by the container mid-run. On 2026-09-22 a five-hour PHP transfer replay was
confounded this way: the backend was edited heavily while it ran, including a version that could
hang on a timed-out pipe, and the first case exhausted its deadline with no artifact.

**Why:** a measurement whose code changed underneath it is not a measurement of anything, and the
failure looks exactly like the thing being measured failing.

**How to apply:** before any run longer than a few minutes, export the committed tree and mount
that instead:

    F=<scratchpad>/frozen; rm -rf "$F"; mkdir -p "$F"
    git archive HEAD src benchmarks > "$F.tar" && tar -xf "$F.tar" -C "$F" && rm "$F.tar"
    [ "$(git ls-files src benchmarks | wc -l)" -eq "$(find "$F" -type f | wc -l)" ] || echo TRUNCATED
    docker run ... -v "$F/src:/app/src:ro" -v "$F/benchmarks/push/family_census.py:/census.py:ro" ...

VERIFY the count. Piping `git archive | tar -x` once produced an export missing the whole
ontology (`ruleset/semantic`, `obligations`, ...) — every tracked file after `groovy` alphabetically —
and the pipeline reported success because tar's status was never checked. Every scan on that export
died at its first fact load, and it looked like a slow run for fourteen minutes. Record the frozen
commit hash in the measurement. Also: only one engine container at a time on
this 7 GB host — a second one (or the host test suite) alongside a replay causes memory pressure
and CPU starvation that masquerade as engine timeouts. And never `pkill -f` a pattern that appears
in your own command line; it kills the shell issuing it and nothing after it runs.
See [[joern-gated-tests-run-nowhere]] and [[reopen-a-zero-result]].
