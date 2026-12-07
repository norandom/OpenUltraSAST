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

```text
# app.py::download
annotation failed: source could not be read
```

## Answers

### Answer 1, sample 0

- app.py:6 access_control, confidence 0.8; at the labelled location: yes; family of the label: no

### Answer 2, sample 1

no findings

### Answer 3, sample 2

- app.py:6 access_control, confidence 0.8; at the labelled location: yes; family of the label: no

## Vote

- app.py:6 access_control: named by 2 of 3 answers, counts

## Outcome

- outcome: miss
- cause: no annotation
- why: the hunter received no annotation of the labelled function: engine_flows at app.py::download, line 5: annotation failed: source could not be read
- also holds: wrong family
