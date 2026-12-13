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

62 bytes shown to the hunter for this change

state of the labelled function's annotation: failed

#### app.py::download, line 5, labelled

- ok: false
- reason: source_unreadable (the rest of the reason is in the stored row)
- version: 3
- bytes_read: 0
- image_digest: sha256:fixture-image
- joern_version: 4.0.1
- exit_status: none
- startup_seconds: 0.0
- query_seconds: 0.0
- cache: unreadable
- cache_key: none
- input_proof_path: not recorded
- input_proof_bytes: not recorded
- graph_bytes: not recorded
- questions_started: not recorded
- questions_answered: not recorded

```text
# app.py::download
annotation failed: source could not be read
```

## Answers

### Answer 1, sample 0

hits the label: no

- app.py:6 access_control, confidence 0.8; at the labelled location: yes; family of the label: no

### Answer 2, sample 1

failed: APIConnectionError; the call gave no answer, so it names nothing

### Answer 3, sample 2

hits the label: no

- app.py:7 access_control, confidence 0.8; at the labelled location: yes; family of the label: no

## Vote

- app.py:6: named by 2 of 3 answers, counts; families: access_control (2)
- app.py:7: named by 2 of 3 answers, counts; families: access_control (2)

The vote is the answers' agreement; it decides no hit (each answer is read against the label).

## Outcome

- outcome: miss
- annotation of the labelled function: failed (joern: failed, trace: masked)
- answers that hit the label: none, 0 of 3 (2 needed)
- answer-side cause: wrong family
- why: samples 0 and 2 name the labelled location, and fewer than 2 of 3 name it with the label's family (path)
- also holds: none
