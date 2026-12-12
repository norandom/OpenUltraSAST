# Research and design decisions: task 3.3 run bundle

## Summary

- **Feature:** `dspy-driver`, task 3.3.
- **Discovery scope:** extension of the existing hunt CLI, page renderer and sampling wrapper.
- **Key findings:**
  - `pages.ExampleRun` is the complete page input, but no persisted form or page path exists.
  - The current generic runner keeps one model result and cannot reconstruct the three-answer page contract.
  - Task 3.3 precedes the deferred E1 command, so the bundle contract must stand alone and E1 may later write it.

## Research log

### Existing integration seam

- **Context:** Requirements 3.5 and 3.6 name commands that the approved design had not specified enough to implement.
- **Sources consulted:** `src/openultrasast/hunt/cli.py`, `runner.py`, `pages.py`, `sampling.py`, `artifact.py`,
  `pyproject.toml`, requirements 3.1 to 3.6, and design Amendments 1, 12 and 15.
- **Findings:** `pages.render_page` is already a pure function of an `ExampleRun`; `sampling.ask` already owns
  three distinct samples. The generic runner neither persists `ExampleRun` nor retains the rows, answers, vote
  and annotation states needed to recreate it. Only the `ousast` console script is registered.
- **Implications:** task 3.3 needs a small persistence boundary and a console-script registration. It must not
  change the generic runner or invent the deferred E1 orchestration.

### Cost statement and rerun boundary

- **Context:** 3.6 requires the cost to be stated before a rerun starts.
- **Sources consulted:** the existing hunt spend ledger and the maintainer's approved task 3.3 contract of
  2026-12-12.
- **Findings:** token cost cannot be known before generation. A caller can name an authorization ceiling, while
  the command can state the fixed three-call shape and model before the first call and record measured spend
  afterward.
- **Implications:** `--ceiling-usd` is required and recorded; it is not presented as a token-derived quotation.
  No paid call is part of task 3.3 validation.

## Architecture pattern evaluation

| Option | Strength | Limitation | Decision |
| --- | --- | --- | --- |
| Persisted `ExampleRun` bundle | Real fresh rerun; reusable by E1; no engine work | Adds one versioned file contract | Selected |
| Cache-only replay | Smallest change; zero calls | Does not satisfy “run again” | Rejected |
| Defer behind E1 | E1 would own all run state | E1 is deferred and the approved order puts 3.3 first | Rejected |

## Design decisions

### Versioned, content-addressed bundle

- **Selected approach:** `run.json` indexes an example and arm to a content-addressed serialized `ExampleRun`
  and immutable rendered page. Reruns write distinct content-addressed attempt records and pages.
- **Rationale:** the page renderer remains the sole interpretation rule; content identity detects mixed or edited
  records; E1 can later produce the same contract without moving CLI ownership.
- **Trade-off:** the first schema is deliberately narrow and rejects unknown versions instead of attempting a
  migration.

### Stored annotations, fresh answers

- **Selected approach:** rerun loads the stored rendered inputs, rows and annotation states, verifies the named
  checkout, and asks exactly three new samples. It starts no producer or engine.
- **Rationale:** every arm sees the same annotation bytes, while “rerun” remains a real driver execution.
- **Trade-off:** a rerun requires the exact checkout and the original model configuration; it is not an editor for
  either.

### Attempt-local cache and reconstructible program

- **Selected approach:** each rerun uses a new empty DSPy cache and no answer store, then verifies every sample was
  model-sourced with no DSPy cache hit. The bundle stores the `HuntProgram` constructor fields and dumped DSPy
  state; reconstruction must reproduce its recorded program ID.
- **Rationale:** distinct rollout IDs alone do not make a later rerun fresh, and a program ID is an identity check,
  not enough state to rebuild the program.
- **Trade-off:** schema version 1 supports the recorded `HuntProgram` shape only; another program kind requires a
  new schema and revalidation.

### Canonical identity and refusal exits

- **Selected approach:** example and attempt IDs hash compact, sorted, UTF-8 JSON plus a final newline, excluding
  their own identifiers; pages hash their exact UTF-8 Markdown bytes. Expected bundle and checkout errors return
  2 without a traceback, while unexpected runtime failures return 1 with an exception type only.
- **Rationale:** content addressing is testable only when byte encoding and self-field treatment are fixed, and a
  CLI contract needs stable refusal behavior.
- **Trade-off:** unknown schema versions are refused rather than migrated implicitly.

## Risks and mitigations

- Edited or mixed bundle files could describe the wrong arm — verify schema, content and page digests before use.
- An example identifier could become a path — resolve only through the run index; filenames are digests.
- A rerun could silently use changed source — verify Git head and stored source digests before the first model call.
- A cost line could sound like a price quotation — label the caller-supplied value as an authorization ceiling and
  record measured spend separately.
- A distinct rollout ID could still hit an earlier DSPy cache — use a new empty attempt-local cache, no answer
  store, and verify model source/call/cache fields.
- A program ID alone cannot reconstruct a compiled driver — store constructor fields and DSPy state, then recompute
  and compare the ID before any call.

## References

- `.kiro/specs/dspy-driver/requirements.md`, 3.1 to 3.6.
- `.kiro/specs/dspy-driver/design.md`, Amendments 1, 12, 15 and 24.
- `.kiro/steering/code-standards.md` and `.kiro/steering/safety-net.md`.
