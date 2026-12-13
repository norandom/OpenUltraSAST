# fixture-path-1, arm C

- book digest: fixture-book-digest
- repository: fixture/app
- base: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
- head: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
- kind: vulnerability
- producers masked in this arm: trace
- inputs the hunter received: callers, change_summary, def_use, engine_flows, entry_points, families, function_text, hunks, obligations, roles
- run status: hunt_covered
- spend: 0.0042 USD

## Label

- family: path
- function: download, app.py lines 4 to 9
- changed lines at head: app.py 4 to 9
- label source: GHSA-fixture
- language: python

## Annotations

### trace (producer trace)

masked in this arm: the hunter did not receive it

### engine_flows (producer joern)

64 bytes shown to the hunter for this change

state of the labelled function's annotation: empty

#### app.py::download, line 5, labelled

- ok: true
- reason: none
- version: 3
- bytes_read: 2048
- image_digest: sha256:fixture-image
- joern_version: 4.0.1
- exit_status: 0
- startup_seconds: 12.5
- query_seconds: 1.25
- cache: hit
- cache_key: fixture-key
- input_proof_path: not recorded
- input_proof_bytes: not recorded
- graph_bytes: not recorded
- questions_started: not recorded
- questions_answered: not recorded

```text
# app.py::download
flows: no source-to-sink path
dominance: none
```

## Answers

### Answer 1, sample 0

failed: unparseable; the answer could not be parsed, so it names nothing

### Answer 2, sample 1

hits the label: no

no findings

### Answer 3, sample 2

hits the label: no

no findings

## Vote

the answers name no location

The vote is the answers' agreement; it decides no hit (each answer is read against the label).

## Outcome

- outcome: miss
- annotation of the labelled function: empty (joern: empty, trace: masked)
- answers that hit the label: none, 0 of 3 (2 needed)
- answer-side cause: nothing named
- why: samples 1 and 2 name no location
- also holds: none
