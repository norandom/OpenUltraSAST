# E0, the delivery check of the dspy driver

- book: a1960d395316e50eba6d5ded5521150e191da407922ef27da03a98e749b5c823 (frozen 2026-12-03)
- measurement evidence: current census contract 1
- changes: 1, 1 vulnerable, 0 ordinary
- image stamp, engine digest (in the Joern cache key): 2aa095f9dfc5ab47caf47d7a18750383d1fb4a3aeda26fae86fbcf50cbf1f075 (4619 entries, 2588371607 bytes under /opt/joern-cli, /opt/java/openjdk, /venv, without the package)
- code digest (the package and the driver, not in the Joern cache key): ad173e1aae9cc2348da10ff9af7c75762705e2927badbfa3ec5928e83ee25666 (389 entries, 4901080 bytes under /app/benchmarks/driver, /venv/bin/ousast, /venv/bin/ousast-hunt, /venv/lib/python3.12/site-packages/openultrasast, /venv/lib/python3.12/site-packages/openultrasast-2.2.0a1.dist-info)
- engine as the run finds it: JAVA_HOME /opt/java/openjdk, java /opt/java/openjdk/bin/java, joern /opt/joern-cli/joern, joern-parse /opt/joern-cli/joern-parse, jssrc2cpg /opt/joern-cli/jssrc2cpg.sh, pysrc2cpg /opt/joern-cli/pysrc2cpg
- reserved-repository guard: 12 identities read from 22 of benchmarks/measurements/*/NOTES.md, 1 of benchmarks/measurements/*/accepted_repos.json, 1 of benchmarks/valid/pilot/pool-valid.toml
- API keys: none set (checked: DEEPSEEK_API_KEY, OPENROUTER_API_KEY)
- engine sessions started: 1 total (head 1, fixing revision 0), by the recorded cause of their rows: engine_timeout 1
- engine processes started: 4 (joern 3, pysrc2cpg 1); every process started: 20
- wall: 718.6 s; annotation digest: c4261e06cf4792e34b05c91f95cfc46f46fb4c4e81818bb2779c4d7277ed382f
- changes not measured: none
- the command exits 0: every change was measured
- engine sessions started in under one second: 0 (a JVM takes seconds to start; read these before their rows)

## Readiness

One verdict per family: ready when at least four of five vulnerable examples are covered by any annotation, trace or Joern (requirement 5.4, Amendment 16); not measured when a change was not. For path, covered means a source-to-sink flow reaches the labelled function: a Joern answer with a dominance answer and no flow is counted under dominance only and does not cover. The columns per producer are counts beside the verdict, not verdicts.

| family | covered by any annotation | readiness | trace covers | joern covers | joern dominance only | covered, fix still flows |
|---|---|---|---|---|---|---|
| access_control | 0 of 1 | not ready | 0 of 1 | 0 of 1 | - | - |
| path | 0 of 0 | not ready | - | 0 of 0 | 0 | 0 of 0 |

- access_control: not ready, held by langflow-get-flow-by-id-or-endpoint-name-2c9f498 (python: trace failed: to be read, joern failed: engine timed out: engine_timeout)
- path: not ready

A covered path example means a route-handler parameter or request accessor reaches a listed file sink in the labelled function; it does not say the flow is the defect: see the column "covered, fix still flows" (whether the fixing revision still receives a flow) and the count of ordinary changes that received a flow (Amendment 19).

Ordinary changes that received a flow (at least one Joern row with a flow): 0 of 0. Ordinary changes with a present annotation: trace 0 of 0, joern 0 of 0.

## Vulnerable examples by family and language

| family | language | examples | covered by any annotation | trace present | trace empty | trace failed | joern present | joern empty | joern failed |
|---|---|---|---|---|---|---|---|---|---|
| access_control | python | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 1 |
| access_control | typescript | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| path | python | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| path | typescript | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Vulnerable examples

| case | family | language | labelled rows | trace | joern | covered by | flows | dominance answers | guard is a decorator | fix still flows |
|---|---|---|---|---|---|---|---|---|---|---|
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | access_control | python | 1 | failed: to be read | failed: engine timed out: engine_timeout | none | 0 | 0 | no | - |

Guard is a decorator: the decorators written above the labelled function at the vulnerable head and at the fixing revision, read with the parser that gives the Joern producer its decorator lines (asked_subject._decorators_above); the guard is a decorator when the fix adds, removes or changes a decorator of the function, and it is not when the fix leaves them as they are.

Fix still flows (covered path examples only): .

## What the covering annotations name

Per vulnerable example and producer, the operation each annotation that covers the labelled function names, so a person can read whether it is the vulnerable one (Amendment 18): Joern's dominance operation or flow sink with its file and line (for path, only flows cover), the trace's operation with its line and the function of its last hop.

| case | family | producer | operation named |
|---|---|---|---|
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | access_control | - | none covers |

## Causes

The vulnerable examples a producer does not cover, by state, statement and recorded reason.

### joern

| state | statement | reason | count | examples |
|---|---|---|---|---|
| failed | engine timed out | engine_timeout | 1 | langflow-get-flow-by-id-or-endpoint-name-2c9f498 |

### trace

| state | statement | reason | count | examples |
|---|---|---|---|---|
| failed | to be read | - | 1 | langflow-get-flow-by-id-or-endpoint-name-2c9f498 |

## Ordinary examples

0 ordinary examples (requirement 5.3).

| producer | examples with a present annotation | rows present | rows empty | rows failed | rows masked |
|---|---|---|---|---|---|
| trace | 0 | 0 | 0 | 0 | 0 |
| joern | 0 | 0 | 0 | 0 | 0 |

## Producer times

Start-up once per engine session, apart from the query time (requirement 5.6).

The parts of a change overlap (its rows' time holds the trace's and the engine's); its wall time is apart.

| case | wall s | checkout s | rows s | trace s | joern start-up s | joern query s |
|---|---|---|---|---|---|---|
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | 709.7 | 1.2 | 708.1 | 43.5 | 314.3 | 300.0 |

| case | build language | status | rows | from the store | started | input proof | proof bytes | source bytes | graph bytes | questions started | questions answered | start-up s | query s | exit | cause of its rows |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | python | governed failure | 1 | 0 | yes | docs/docs/API-Reference/python-examples/api-build/build-flow-and-stream-events-2.py | 329 | 15990139 | 100844582 | 1 | 0 | 314.3 | 300.0 | - | engine_timeout 1 |

## Joern cache

| state | rows |
|---|---|
| not_stored | 1 |

Rows not stored: 1.

Rows of the fixing-revision checks, by cache state: none.

## Rows

Every row with the bytes its producers read and the engine's exit status.

| case | row | label | trace | trace bytes | joern | cache | joern bytes | exit | query s |
|---|---|---|---|---|---|---|---|---|---|
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | src/backend/base/langflow/helpers/flow.py:399 | 1 | failed: to be read | 69233 | failed: engine timed out: engine_timeout | not_stored | 15990139 | - | 300.0 |
