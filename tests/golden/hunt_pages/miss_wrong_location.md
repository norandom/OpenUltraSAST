# fixture-path-1, arm A

- book digest: fixture-book-digest
- repository: fixture/app
- base: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
- head: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
- kind: vulnerability
- producers masked in this arm: joern, trace
- inputs the hunter received: callers, change_summary, def_use, entry_points, families, function_text, hunks, obligations, roles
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

masked in this arm: the hunter did not receive it

## Answers

### Answer 1, sample 0

hits the label: no

- app.py:40 path, confidence 0.8; at the labelled location: no; family of the label: yes
  rationale: Another open.

### Answer 2, sample 1

hits the label: no

- app.py:40 path, confidence 0.8; at the labelled location: no; family of the label: yes
  rationale: Another open.

### Answer 3, sample 2

hits the label: yes

- app.py:40 path, confidence 0.8; at the labelled location: no; family of the label: yes
  rationale: Another open.
- app.py:6 path, confidence 0.8; at the labelled location: yes; family of the label: yes
  rationale: The name reaches open unchecked.

## Vote

- app.py:6: named by 1 of 3 answers, does not count; families: path (1)
- app.py:40: named by 3 of 3 answers, counts; families: path (3)

The vote is the answers' agreement; it decides no hit (each answer is read against the label).

## Outcome

- outcome: miss
- annotation of the labelled function: masked (joern: masked, trace: masked)
- answers that hit the label: sample 2, 1 of 3 (2 needed)
- answer-side cause: wrong location
- why: samples 0, 1 and 2 name the label's family (path), and fewer than 2 of 3 name it at the labelled location
- also holds: none
