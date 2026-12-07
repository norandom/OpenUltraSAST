---
name: joern-gated-tests-run-nowhere
description: The Joern-requiring tests skip on the host and cannot run in the image; how to actually run them
metadata:
  type: project
---

`tests/test_cpg_queries_compile.py` (six tests over the Scala CPG queries) had never run in either
environment: the `openultrasast:dev` image installs `.[semantic]` and has no pytest, the host venv has
pytest and no Joern. Discovered 2026-09-19 while fixing a sink-matcher false positive found by the family
census.

Run them by mounting the host's site-packages into the image, which needs no network and installs nothing:

    docker run --rm --init --network none --memory 4g --entrypoint bash \
      -v "$PWD/src:/app/src:ro" -v "$PWD/tests:/app/tests:ro" -v "$PWD/pyproject.toml:/app/pyproject.toml:ro" \
      -v "$PWD/.venv/lib/python3.11/site-packages:/hostsp:ro" -e PYTHONPATH=/hostsp -e TMPDIR=/tmp \
      openultrasast:dev -c 'cd /app && python -m pytest tests/test_cpg_queries_compile.py -q'

Use `bash -c`, never `bash -lc` (found 2026-12-07): a login shell resets PATH and drops /opt/joern-cli, so the
run printed "5 passed, 28 skipped in 0.36s" and had tested nothing. The test file now fails at collection in
that case.

Host venv is Python 3.11, image is 3.12; pytest and its deps are pure Python so the mismatch does not matter.
Takes about 100s because each test builds a real CPG.

**Why:** every Scala query change is otherwise unverified until a measurement fails hours later, which is the
project's most repeated failure shape. Four false-positive bug classes in the text matchers shipped this way.

**How to apply:** run this after any edit to `src/openultrasast/cpg/queries/*.sc`, before trusting a
measurement. The recipe is also in that test module's docstring. See [[openultrasast-detection-goal]].
