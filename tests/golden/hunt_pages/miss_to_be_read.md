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

state of the labelled function's annotation: present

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

hits the label: yes

- app.py:6 path, confidence 0.8; at the labelled location: yes; family of the label: yes
  rationale: The name reaches open unchecked.

### Answer 2, sample 1

hits the label: no

- app.py:40 access_control, confidence 0.8; at the labelled location: no; family of the label: no

### Answer 3, sample 2

hits the label: no

no findings

## Vote

- app.py:6: named by 1 of 3 answers, does not count; families: path (1)
- app.py:40: named by 1 of 3 answers, does not count; families: access_control (1)

The vote is the answers' agreement; it decides no hit (each answer is read against the label).

## Outcome

- outcome: miss
- annotation of the labelled function: present (joern: present, trace: masked)
- answers that hit the label: sample 0, 1 of 3 (2 needed)
- answer-side cause: to be read
- why: no answer-side cause holds for 2 of 3 answers (named the labelled location: sample 0; named the label's family: sample 0; named no location: sample 2); the records do not decide between "annotation wrong" and "annotation right and not used", so a person sets the cause
