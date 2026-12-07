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

195 bytes shown to the hunter for this change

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

```text
# app.py::download
flows 1:
source request.args.get("name") kind framework
step 1 app.py:download:5
sink open(full) file app.py line 8 method download
sanitizers none
sanitized no
dominance: none
```

## Answers

### Answer 1, sample 0

- app.py:40 path, confidence 0.8; at the labelled location: no; family of the label: yes
  rationale: Another open.

### Answer 2, sample 1

- app.py:40 path, confidence 0.8; at the labelled location: no; family of the label: yes
  rationale: Another open.

### Answer 3, sample 2

- app.py:6 path, confidence 0.8; at the labelled location: yes; family of the label: yes
  rationale: The name reaches open unchecked.

## Vote

- app.py:6 path: named by 1 of 3 answers, does not count
- app.py:40 path: named by 2 of 3 answers, counts

## Outcome

- outcome: miss
- cause: wrong location
- why: the vote carries path at app.py:40, and no location it carries lies within 10 lines of the labelled function
- also holds: none
