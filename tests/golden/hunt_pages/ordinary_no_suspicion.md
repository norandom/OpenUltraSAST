# fixture-ordinary-1, arm C

- book digest: fixture-book-digest
- repository: fixture/app
- base: cccccccccccccccccccccccccccccccccccccccc
- head: dddddddddddddddddddddddddddddddddddddddd
- kind: ordinary
- producers masked in this arm: trace
- inputs the hunter received: callers, change_summary, def_use, engine_flows, entry_points, families, function_text, hunks, obligations, roles
- run status: hunt_covered
- spend: 0.0042 USD

## Label

- none: an ordinary change, so a location the vote carries is a suspicion
- changed lines at head: app.py 10 to 15

## Annotations

### trace (producer trace)

masked in this arm: the hunter did not receive it

### engine_flows (producer joern)

62 bytes shown to the hunter for this change

#### app.py::helper, line 11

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
# app.py::helper
flows: no source-to-sink path
dominance: none
```

## Answers

### Answer 1, sample 0

no findings

### Answer 2, sample 1

no findings

### Answer 3, sample 2

no findings

## Vote

the answers name no location

## Outcome

- outcome: no suspicion
- why: the vote carries no location
