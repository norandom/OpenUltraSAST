# Design Document: the DSPy driver, stage one

## Overview

This design covers stage one only, as Requirement 7.4 demands: the example book, the wiring of abstract
interpretation into the driver, the cache, the delivery check E0 and the baseline E1. It adds no stage
that has no result before it.

The finding that shapes it: `src/openultrasast/hunt/` already has the seam this stage needs. A driver input
is produced by a versioned **producer** (`hunt/producers.py`), every producer records provenance
(`ok`, `reason`, `version`, `bytes_read`), and an experiment arm is a **mask** that drops producers or
inputs (`hunt/ablation.py`, `ousast-hunt run --mask`). So the wiring is two new producers and two new
inputs, and E1 is a paired ablation over three masks. Nothing here is a new framework.

Every statement about existing code below was read on 2026-11-30, not run, except where "run" is said.

### Goals

- The driver receives the prover's trace and Joern's results for a change, or a stated cause why not.
- A maintainer can open one page per example and see input, answers, hit or miss, and the miss cause.
- E0 and E1 run from two commands, write their records, and can be read against fixed marks.
- A second run of E0 starts no engine; a second run of E1 makes no model call.

### Non-Goals

- No change to the driver's signature, module, instruction or tools. E1 measures the driver as built.
- No compilation, no case memory, no curator, no new engine query or fact.
- No change to the hook, the scan path, the proof arm or the benchmark machinery.
- No new shared contract. The core model contract (`hunt/model_contract.py`) is not adopted in this stage.

## Boundary Commitments

### This Spec Owns

- Two producers, `trace` and `joern`, and their two driver inputs.
- The example book: its manifest, its repositories map, its freeze digest.
- The sampling wrapper (three answers per question, found on two of three).
- The page renderer and the two commands that run E0 and E1.
- The cache keys for Joern results and model answers in the memory store.

### Out of Boundary

- `hunt/prover.py`, `semantic/`, `cpg/`, `model/taint.py`, `model/dominance.py`: called, never changed. A
  missing fact or an unresolved call is recorded as a cause and reported to `engine-change-scoped-analysis`.
- `hunt/program.py` beyond the input table; `hunt/ablation.py`, `hunt/runner.py`, `hunt/accept.py`,
  `hunt/propose.py`: used as built.
- Every admission and evaluation population.

### Allowed Dependencies

- `openultrasast.hunt` (producers, table, runner, ablation, metric, program), `openultrasast.hunt.prover`.
- `openultrasast.cpg.backend.JoernBackend`, `openultrasast.model.specs`, `model.taint`, `model.dominance`.
- `openultrasast.memory` and `openultrasast.budget` (after roadmap step C1 moves them out of `plane/`).
- DSPy 3.4.x as pinned. No new third-party package.

### Revalidation Triggers

- A change of a producer's output shape or version: every stored annotation of that producer is void.
- A change of the engine image, the Joern version or a query file: every cached Joern result is void.
- A change of the example book after its freeze: a new digest, a new series (Requirement 1.7).
- A change of the driver's program, model or sampling settings between arms: the run is refused.

## Architecture

### Existing Architecture Analysis

| Existing part | What stage one does with it |
| --- | --- |
| `producers.PRODUCERS`: `diff`, `source`, `semantic`, `taxonomy`; each a `Producer(name, version, columns, compute)` | adds `trace` and `joern` in the same form |
| `table.FEATURE_NAMES`, `PROVENANCE_NAMES` | adds the two producers' columns; provenance columns come for free |
| `program.INPUTS` (name, feature column, description) | adds `trace` and `engine_flows`; order after `obligations` |
| `prover.prove_change(root, change, ctx)` returns `ProverResult(findings, coverage, degradations, traces)` | called once per change by the `trace` producer |
| `model/specs`: taint spec for `path` in Python, JavaScript and TypeScript; dominance spec for `access_control` in all three (run on 2026-11-30) | the `joern` producer asks both, per changed function |
| `ablation.Manifest`, `register`, `run`, `analyse`: paired arms, masks, registered before the run | E1 is one manifest with three masks |
| `runner.run`: resumable, one record per change, spend ledger, `InstrumentFailure` | unchanged; the sampling wrapper sits around the program |
| `metric.search_outcome`: a finding within ten lines of the label | the hit rule of Requirement 6.3 |
| `memory.MemoryStore.put_blob / get_blob` by content | the cache |

### Boundary Map

```mermaid
flowchart LR
    book["Example book: manifest + repos map + digest"] --> rows["compute_rows per change"]
    rows --> p1["producers that exist: diff, source, semantic, taxonomy"]
    rows --> p2["trace producer -> prove_change"]
    rows --> p3["joern producer -> JoernBackend, taint and dominance queries"]
    p3 <--> cache["memory store: joern results by key"]
    p1 --> table["feature table with provenance"]
    p2 --> table
    p3 --> table
    table --> e0["E0: delivery report, no model"]
    table --> arms["three masks"]
    arms --> prog["HuntProgram, asked 3 times"]
    prog <--> cache2["memory store: answers by request digest"]
    prog --> pages["one page per example"]
    pages --> e1["E1: counts, paired differences, the mark"]
```

### Technology Stack

| Layer | Choice | Note |
| --- | --- | --- |
| Driver | DSPy 3.4.1, `HuntProgram` as built, DeepSeek through `dspy.LM` | unchanged in this stage |
| Trace | `hunt/prover.py` over tree-sitter | no engine start |
| Engine | Joern inside the shipped image, through `JoernBackend` | the image is rebuilt from HEAD before the first recorded run |
| Store | `openultrasast.memory`, file backend by default, S3 on RustFS when `OUSAST_MEMORY` says so | no bucket setup in this stage |

## File Structure Plan

### Effective Directory Structure

```
src/openultrasast/hunt/
  annotations/
    trace_producer.py       trace producer and positive-fact selection
    shared.py               Joern request construction and closed cause statements
    route_registrars.py     validated producer-owned registrar-table loader
    route_registrars.toml   FastAPI registrars for the hunter producer only
    engine_*.py             Joern session, call, row and answer handling
    cache.py, cache_key.py  stored annotation bodies and cache identity
    import_closure.py       static transitive project-module closure for cache identity
    asked_subject.py        changed function/decorator subject selection
    commit_export.py        keyed source export
  sampling.py         ask a program k times, vote, keep every answer
  pages.py            render one page per example from run records; set the miss cause
  run_bundle.py       versioned persisted ExampleRun bundles and content validation
  cli.py              run, page and rerun command dispatch
  book.py             load, check and freeze the example book; refuse reserved repositories
benchmarks/driver/
  book/               book.toml (the thirty changes), repos.json is local and git-ignored
  e0.py               the delivery-check command and refusal boundary
  e0_change.py        one change's measured rows
  e0_fix.py           fixing-revision flow check
  e0_operations.py    covering-operation reading
  e0_report.py        E0 record and report rendering
  e0_compare.py       compare the final pair of E0 records
  e0_compare_rows.py  row-level comparison helpers
  e0_markdown.py      E0 Markdown rendering
  image_stamp.py      engine stamp and separate project-code digest
  e1.py               planned in task 5.1; not present in task 4.4
tests/
  test_hunt_annotations_*.py, test_route_parameter_sources.py
  test_driver_e0*.py, test_driver_image_stamp.py
  test_hunt_sampling.py, test_hunt_pages.py, test_hunt_cli.py, test_hunt_book.py
```

This layout incorporates Amendments 6 and 17 to 24. The final E0 records are published; the task 5.1 E1
command has not been produced.

### Modified Files

- `src/openultrasast/hunt/table.py`: `FEATURE_NAMES` gains `"trace": ("trace",)` and
  `"joern": ("flows", "dominance")`.
- `src/openultrasast/hunt/producers.py`: `PRODUCERS` gains the two producers.
- `src/openultrasast/hunt/program.py`: `INPUTS` gains two rows; nothing else.
- `src/openultrasast/hunt/cli.py`: two subcommands, `page` and `rerun` (Requirement 3.5, 3.6).

## System Flows

**E0.** Load the frozen book. For each change, check out its head, run `compute_rows` with all producers.
Write the annotation of each producer with its provenance. Report per family and language how many
vulnerable examples have a nonempty annotation whose trace or flow touches the labelled function, and the
causes for the rest. No program is built and no key is set.

**E1.** Register one manifest: the book's digest, the three masks, model and version, three samples, the
ceiling, the mark of Requirement 6.4. Run the arms over the same changes. For each example and arm, ask
three times, keep the three answers, vote. Render the pages. Compare each annotated arm with the arm
without annotation, per family. State whether the mark is met.

The three masks, over the same program:

| Arm | Mask (dropped) | Families reported |
| --- | --- | --- |
| A none | `trace`, `joern` | both |
| B prover | `joern` | access control |
| C joern | `trace` | path traversal, and access control through the dominance answer |

## Requirements Traceability

| Requirement | Met by | Checked by |
| --- | --- | --- |
| 1.1 to 1.4 | `book.py`, `benchmarks/driver/book/book.toml` | `test_hunt_book`; the list the maintainer approves |
| 1.5 | `book.py` refuses a repository named by a reserved population; it reuses the guard the tree has for reserved repositories | a test with a reserved identity |
| 1.6, 1.7 | the freeze digest in every record | a test that an edited book gives a new digest and refuses a mixed series |
| 2.1 | `annotations.trace` | a fixture change with a known trace; bytes nonzero |
| 2.2 | `annotations.joern` | one Python and one TypeScript repository in the shipped image |
| 2.3, 2.5 | the closed cause lists; failed is not empty | a test per cause; an engine that exits nonzero gives `failed` |
| 2.4, 5.6 | provenance columns plus engine exit status, start-up and query seconds | the E0 record |
| 2.6 | E0 and E1 refuse a Joern result that does not carry the image digest | a test |
| 2.7, 4.2, 4.3 | arms read the same stored table; the manifest names one difference | a test that a second difference is refused |
| 2.8, 5.7 | cache keys | E0 run twice: second run starts no engine, same bytes |
| 3.1 to 3.4 | `pages.py` | golden pages on fixtures |
| 3.5, 3.6 | `ousast-hunt page`, `ousast-hunt rerun` | a test with the scripted model |
| 4.1, 4.8 | `ablation.register` and one decision line appended to the record | the registered file exists before the first call |
| 4.4, 4.5 | `ablation.analyse` plus the top-K counts | a fixture analysis |
| 4.6, 6.7 | the runner's budget and the spend meter | a test that the run stops at the ceiling and keeps its records |
| 4.7 | the instrument-failure share per arm | a test at two failures in ten |
| 5.1 to 5.5 | `benchmarks/driver/e0.py` | the E0 record itself |
| 6.1 to 6.6, 6.8 | `benchmarks/driver/e1.py` | the E1 record under `benchmarks/measurements/` |
| 6.3 | `sampling.py` | a test of the vote on scripted answers |
| 7 | this document covers stage one only | review |
| 8.1, 8.2 | `book.py` and `runner.refuse_pilot` | tests |
| 8.4, 8.5 | the spend ledger; the commands unset both keys unless `--paid` is given | a test |

## Components and Interfaces

### Producer `trace`

- **Input:** root, change, path, line, the shared `Context`.
- **Does:** calls `prove_change` once per change (kept on the context), selects traces only when a hop's
  recorded file and exact function span match the asked function at the same hop index and its call or
  operation line lies in that span, and renders each as ordered text: entry and boundary, parameters
  with origin, each hop with the guards before its call, the operation with its line and arguments, the
  guards required, those that dominate, and what is missing.
- **No result:** the positive fact "call unresolved" for an unambiguous function span, or an instrument's
  own failure on the file such as "language not supported" (Amendment 21). A hop whose parser function
  shares its name or lines in its file is ambiguous and supplies no trace. Anything the prover merely
  failed to find reads "to be read".
- **Output column:** `feature.trace.trace`, a list of trace texts or the cause statement.

### Producer `joern`

- **Input:** as above.
- **Does:** builds or loads the graph for the change's head revision once per revision, then asks, for
  each changed function, the taint query with the `path` spec of the file's language and the dominance
  query with the `access_control` spec. Renders flows as ordered steps (source, each step with file and
  line, sink, sanitizers on the path) and the dominance answer as operation, guard, and whether the guard
  dominates.
- **No result:** one cause from: no source-to-sink path; language not supported; engine did not start;
  engine timed out; engine out of memory; function not found in graph; source could not be read (Amendments
  3 and 18). "No path" is a result of a query that ran; the other six are failures. A changed decorator line is asked as the
  function it decorates (Amendment 4).
- **Instrument proof:** the record holds the image digest, the Joern version, the source bytes the graph
  was built from, the exit status, start-up seconds and query seconds. Zero bytes or a nonzero exit marks
  the annotation failed.
- **Output columns:** `feature.joern.flows`, `feature.joern.dominance`.

### Cache

- **Joern result key:** sha256 over repository, revision, file path, function content digest, language,
  family, query file digest, spec digest, engine image digest. Stored with `put_blob("annotations/joern", ...)`.
- **Graph:** the engine's own graph cache is used as it is; this design adds no second one.
- **Model answer key:** the request digest the runner already computes (`runner.input_digest`) plus the
  sample index and the model version. Stored with `put_blob("responses", ...)`. DSPy's own disk cache stays
  on; the store makes the answers reusable from another machine.
- **Void by key:** any changed part of a key is a miss. There is no other pruning in this stage.

### Sampling

- `ask(program, inputs, k=3) -> list[Prediction]`, each call with its own sample index so the cache keeps
  three answers and the model is not asked for one answer three times.
- `vote(predictions, tolerance=10)`: a location counts when at least two of three answers name it within
  the tolerance; the agreement share is kept for every named location.
- To verify in its task: that DeepSeek through `dspy.LM` returns different samples at the fixed
  temperature; if three calls return one cached answer, the design uses DSPy's rollout id for the sample
  index.

### Pages

- One Markdown file per example and arm under the run directory: the label, each annotation with its byte
  count and provenance, the three answers, the vote, hit or miss.
- Miss cause, set from records where they decide it: no annotation (provenance says failed or a cause);
  wrong family (a named location matches, the family does not); wrong location (the family matches, no
  location within tolerance). "Annotation wrong" and "annotation right and not used" need a person: the
  page is marked "to be read" (Requirement 3.4).

### Example book

- `book.toml`: per change an id, repository, base and head revisions, kind (vulnerable or ordinary), and
  for a vulnerable change the family, the labelled file and lines, the fixing revision and the source of
  the label. The format is the manifest `ousast-hunt run` already reads, so no loader is new.
- The freeze writes the digest of the canonical file; every record carries it.

## Error Handling

- A producer never raises into the run: it returns a cause or a failure with its reason, as the existing
  producers do.
- An engine failure fails the annotation, never the run; more than one failed example in ten of an arm
  makes the experiment "not read" (Requirement 4.7).
- The ceiling stops the run and keeps finished records; the report lists what is undone.
- A repository of a reserved population stops the command before any checkout.

## Testing Strategy

- **Unit, offline, no engine and no key:** the cause lists, the cache keys, the vote, the page renderer,
  the book checks. The scripted model that the hunt tests already use stands in for the driver.
- **Engine, in the shipped image:** the `joern` producer on one Python and one TypeScript fixture
  application with a known path traversal; skipped by cause where the image is absent.
- **The measurements are the acceptance:** E0 then E1 on the frozen book, each read against its mark.
  A green unit suite does not close this stage; the two records do.

## Risks, each with what would show it

| Risk | Shown by | Then |
| --- | --- | --- |
| The prover recognises few entries in the book's frameworks (it did on the admission repositories) | E0: access control not ready | the examples and causes go to engine work; E1 runs for the ready family only |
| Joern finds no path on real applications in the time allowed | E0: path traversal not ready, causes "timed out" or "no path" | as above; the start-up and query times are in the record |
| The annotation is right and the driver ignores it | E1 pages: "annotation right and not used" | the next stage is the signature (E4), not more facts |
| Three samples agree always | E1: agreement is 0 or 1 everywhere | E3 is answered early: sampling adds cost and no signal at these settings |
| Thirty examples are too few to tell arms apart | E1: paired difference of one example | the mark of Requirement 6.4 is not met; no claim is made |

## Amendments

Decided by the maintainer on 2026-12-05 (question menu), after the reviews of tasks 2.2 and 2.3. Where an
entry differs from the text above, the entry wins.

1. **Model-answer key (replaces the "Model answer key" line of "Cache").** The key is the digest of the
   rendered inputs the model receives, annotation bytes included, plus the sample index and the model
   version. `runner.input_digest` alone covers the change, the program and the mask, so an edited query
   would leave a stale answer. Built in task 3.1.
2. **Joern results in the cache (adds to "Cache").** A failure is stored only when every engine call of
   that row exited 0 with bytes read and its reason is on the producer's closed list of deterministic
   reasons; a hit returns the same failure. Timeouts, nonzero exits, "engine did not start" and an
   unreadable source are never stored. The cache is off for a working tree with uncommitted or untracked
   changes. The implementer's stricter rule (nothing is stored for a revision whose build was retried or
   lost a file) stays until E0 shows its count of rows "not stored".
3. **Closed cause list of the `joern` producer (adds to "Producer `joern`").** Two statements are added:
   "function not found in graph" and "source could not be read". The producer maps the matching reasons to
   them in place of "engine did not start". Done before the first recorded run, since stored entries
   carry the statement. Task 2.5.
4. **Decorator lines (adds to "Producer `joern`").** A changed decorator line belongs to the function it
   decorates: the question is asked about that function. Other lines outside every function keep the
   module-level rule (only rows on lines outside every function). Task 2.5.
5. **Call depth.** The engine is asked at call depth 0: a sink in a callee is not credited to the caller.
   Kept until E0 is read; E0's coverage of the labelled function is the number that decides.
6. **File plan (replaces the `annotations.py` line of "File Structure Plan").** `hunt/annotations.py` is
   split, with no change of behaviour, into the trace producer, the Joern producer and the cache, each
   under the 400-line cap where the code allows, the tests following. Task 2.6, after task 2.3 is approved
   and before task 2.4.

Decided by the maintainer on 2026-12-06 (question menu), after the debug pass and the fourth review of task
2.3:

7. **Closed engine inputs (adds to "Cache" and "Producer `joern`").** The engine is handed only what the
   key names. Its environment is constructed: `PATH`, `JAVA_HOME`, `JAVA_TOOL_OPTIONS` and the two input
   policy variables pass, the locale is pinned to `C.UTF-8`, the timezone to UTC, and this environment is a
   key part; `HOME` (a fresh empty directory) and `TMPDIR` are passed and not keyed. For a clean checkout
   the graph is built from a raw export of the keyed commit, never from the working tree; a dirty checkout
   builds from the working tree with the cache off. The operator loses `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`,
   `JAVA_OPTS`, locale and timezone overrides, `NODE_OPTIONS`, `PHPRC` and a custom `HOME`.
8. **Image digest.** `OUSAST_ENGINE_IMAGE_DIGEST` is an assertion by whoever runs the producer. Task 4.1
   enforces it before E0: the image carries a stamp written at build time and the run refuses on a
   mismatch.
9. **The frontend (changes "Boundary Commitments" for one task).** `joern-parse` picks the frontend by the
   commit's majority language, so a Python file in a JS/TS-majority repository gets a JavaScript graph; in
   the book this hits open-notebook (89eac04c and f0ca1382) and no other example. Task 2.7 passes the
   declared language to `joern-parse` in `cpg/backend.py`, after task 2.4 and before E0. The backend's
   digest is a key part, so the stored wrong-frontend failures are voided by the change.
10. **Repeated method names (adds to "Producer `joern`").** Joern numbers a repeated method name (a setter
    after its getter is `value1`, overloads are `find1`, `find2`); the source ranges do not. For a named
    subject the producer also accepts the numbered name when the row's lines match the asked span. Task
    2.8, after the split and before task 2.4.
11. **Read in E0, not changed before it.** The dominance answer does not credit an auth decorator of the
    function; E0 reports, per access-control example, whether the labelled function's guard is a
    decorator. The closed cause list stays at its statements; E0's cause table groups by the recorded
    reason, since a parse failure, an empty source and a checkout on another commit read "engine did not
    start", and a wrong-frontend graph reads "function not found in graph".

Decided by the maintainer on 2026-12-06 and 2026-12-07 (question menu), after the review of task 2.4:

12. **One stored table in the E1 run path (changes "Out of Boundary" for task 5.1).** The runner as built
    recomputes the rows in every arm with the store-less `JOERN`. Task 5.1 computes the annotated table
    once with the cached producer, stores it, and renders every arm from it; `runner.py` and `ablation.py`
    may be changed for that and for accepting the three arms without a `full` arm. A run computes only the
    producers whose inputs its mask shows, so arm A and every earlier mask cost what they did before task
    2.4.
13. **`program.py` (replaces "INPUTS gains two rows; nothing else" of "Modified Files").** `program.py` also
    holds the renderer of the two annotation inputs, and `render_rows` is split under the complexity cap.
    The hunter reads, per function: the annotation's text when it is there; `annotation failed:` and the
    closed-list statement when it failed; `dominance: none` for an empty answer; `(not computed)` when the
    producer did not run. These renderings are the designed behaviour and fix the prompt bytes of E1.
14. **One graph per language of a change (adds to "Producer `joern`"; corrects Amendment 9).** The producer
    built one graph per change, for the change's dominant language, each file counted once for added and
    once for removed lines and ties broken by the alphabet. The book's mage-ai vulnerable example changes
    one Python and one TSX file, ties, and was built as TypeScript, so "no other example" in Amendment 9
    did not hold. Task 2.9: a graph is built for the language of each asked file, once per language in a
    change. The key already names the build language, so rows of two languages never share an entry.

Decided by the maintainer on 2026-12-07 (question menu), after the reviews of tasks 3.1 and 3.2:

15. **Reading a run (replaces the hit rule of "Sampling" and adds to "Pages").**
    - The hit rule is requirement 6.3 word for word: an example is found when at least two of its three
      answers hit the label by the metric's rule. Agreement among answers (`vote`) is kept as a view: it
      is shown on the page and counts the suspicions on an ordinary change. The two rules can disagree
      (answers at lines 6 and 24 around a label at 15 are found; two answers that agree away from the
      label are not).
    - An annotation of the labelled function has four states: present, empty, failed, masked. Empty is
      the engine's answer that it found nothing ("no source-to-sink path" beside an empty dominance list;
      a trace with no step). E0 counts empty as not covering the function; a page never reads an empty
      annotation as "to be read" for lack of a cause.
    - A miss carries two things in every arm: the annotation state and the answer-side cause (wrong
      family, wrong location, nothing named, to be read). Arm A reads "masked" and compares with the other
      arms on the answer side.
    - An example with two or more failed answers of three is an instrument failure: not scored, counted
      apart, and counted toward the rule of requirement 4.7.
    Task 3.4 builds the join; task 4.1 uses the empty state.

Decided by the maintainer on 2026-12-07 (question menu), after the reviews of tasks 3.4 and 4.1:

16. **Reading E0 and counting suspicions.**
    - Readiness in E0 is one verdict per family: a family is ready when at least four of five of its
      vulnerable examples are covered by any annotation, trace or Joern. The counts per producer stay in
      the report beside it, because arms B and C of E1 each show one producer.
    - For the path family, covered means a source-to-sink flow reaches the labelled function. A Joern row
      with a dominance answer and no flow is counted in its own column and does not cover a path example.
      The state of such an annotation on a page is still "present".
    - A trace cause statement counts as failed and is listed by its statement. The trace producer emits
      no empty trace, so the empty state of Amendment 15 arises only from Joern.
    - On an ordinary change, the headline of E1 is the share of ordinary changes with at least one
      location that two of three answers agree on. The count of locations is shown beside it, with voted
      lines within ten lines of each other in one file merged into one. Task 5.1 builds this.

Decided by the maintainer on 2026-12-07 (question menus), during and after the first E0 run:

17. **After the first E0 run.**
    - The image stamp that enters the Joern cache key covers the engine path only: the engine, the JDK
      and the Python environment without this project's own package and driver code. The producer's own
      modules are in the key by their content already. The driver code and the package get their own
      digest, checked at start and written in the record, outside the cache key, so adding E1's code does
      not void the rows E0 stored.
    - E1 registers temperature 0.7 for every arm.
    - The answer key also holds the answer store's module (`annotations/cache.py`), the family list
      (`model/taxonomy.py`) and the source readers behind the tools (`preprocess`, `source`).
    - A failed engine build or query that is deterministic on the closed inputs (the engine exits with
      an error) is stored with its cause and exit status and served on the next run. A timeout is not
      stored, and neither is a failure that depends on the machine (a memory limit). The diagnosis of the
      first run decides which recorded failures are which.
    - Both families read not ready in the first E0 run (access control 2 of 5, path 0 of 5). Before E1
      and before the second run, each of the ten vulnerable examples and the failed engine sessions are
      diagnosed, read-only and with no model call (task 4.3).

Decided by the maintainer on 2026-12-08 (question menu), after the diagnosis of the first E0 run:

18. **The cheapest producer levers, then E0 again.**
    - Three bounded changes before the next pair of E0 runs: (1) in the Joern taint question, the
      parameters of a recognised route handler count as sources (this narrows Amendment 5's "parameters
      are not sources" for route handlers only; call depth stays 0); (2) the trace producer states the
      prover's real reason for a function instead of "to be read" where the prover has one; (3) the
      missing access-control spec names found by the diagnosis. Interprocedural flow is not part of this.
    - No failed engine build or query is stored (this replaces the fourth point of Amendment 17: an exit
      status does not separate a deterministic failure from a memory limit). The producer names the real
      cause: "engine out of memory" beside "engine timed out" and "engine did not start"; the exception
      line is kept in the recorded reason; a timeout row carries no other call's exit status. Requirement
      5.7 is read for answered rows; the second run reports the sessions it rebuilt and why.
    - The four large repositories stay in the book and read failed with the real cause on this host. A
      failed overlay step ends the engine session at once; the backend's fall-back to a raw graph is not
      used by the producer.
    - An annotation covers the labelled function only when it is about the asked file: a trace of another
      file's function of the same name does not count. E0's report prints the operation each covering
      annotation names, so a person can read whether it is the vulnerable one.

Decided by the maintainer on 2026-12-08 (question menu), after the reviews of task 4.4:

19. **Corrections to Amendment 18.**
    - The access-control spec names of point (3) are not added: `session.get`, `session.exec` and
      `fetchrow` match by substring in the shared spec files, change the shipped obligation check and the
      prover, add false operations (a Flask session read counted as a database read) and change no E0
      number on this host. They are recorded as candidates for engine work with matching that knows the
      receiver.
    - Route-handler parameters stay as sources for the hunter's Joern producer only; the scan's taint
      request is unchanged. Every parameter counts and no path sanitizer is modelled, so the annotation
      says "a handler parameter reaches a file sink" and nothing more. E0 therefore prints, beside path
      coverage, the number of ordinary changes that received a flow, and for each covered path example
      whether its fixing revision still receives one.
    - `prove_change` in `hunt/prover.py` exceeded the size caps before task 4.4 (complexity 45, about 300
      lines). Task 4.4 replaces single calls inside it and is exempt from the rule that a touched
      function must meet the caps; a differential run showed the prover's output unchanged for its other
      callers. Splitting it is its own task.

Decided by the maintainer on 2026-12-08 (question menu), after four rejected reviews of task 4.4 part (c):

20. **The trace concludes no negative from a name lookup.** For a function an entry reaches that holds no
    operation of its own, the trace states "operation not recognised" only when every call in the function
    is bound to a single target and no target holds an operation. A call the prover cannot bind reads
    "call unresolved" when a declaration of the called name, in the calling file's language, holds an
    operation; otherwise the function gets no stated cause and the row reads "to be read". A function whose
    name occurs more than once in its file gets no stated cause. Each review had found further code shapes
    (import aliases, constructors, functions held in a constant, overloads) where a lookup by name stated a
    false "operation not recognised"; the rule moves no E0 number.
    Also recorded from the reviews of part (b): a failed row's cause, statement, kept line and exit status
    come from one call, the call that ended the build or the question's own call; a kill that the
    container's memory counter does not confirm reads "engine did not start" with the reason code
    `engine_killed`.

Decided by the maintainer on 2026-12-08 (question menu), after the fifth rejected review of task 4.4 part (c):

21. **The trace states positive facts only.** This replaces Amendment 20's rule for "operation not
    recognised" and Amendment 18's mapping of the prover's entry reasons. For a row without a trace the
    producer states "call unresolved" (a call is bound to no single target and a declaration of the called
    name, in the calling file's language, holds an operation), or a cause that names the instrument's own
    failure on the file ("language not supported" and the like). Whatever the prover merely failed to find
    reads "to be read": the producer no longer states "operation not recognised" or "no entry recognised",
    whatever the prover's internal reason. Every negative it stated was refuted on a common code shape
    (import aliases, constructors, overrides, decorators, properties, same-name callers), and on a book row
    (langflow, reached through FastAPI's `Depends`) "no entry recognised" was false. A driver must never
    be told that a function is unreachable or harmless on the strength of a failed lookup. The two phrases
    stay in the closed list as words; no producer emits them until a producer can prove them.

Decided by the maintainer on 2026-12-10 (question menu), before task 4.4 was committed:

22. **Keep the shared instrument frozen and finish the reviewed boundary.**
    - The `fastapi` row added to `ruleset/frameworks.toml` by part (a) is removed. FastAPI route
      registrars are producer input, held in a table owned by `hunt/annotations/` outside the shared
      ruleset and merged only into the hunter's Joern request. Therefore `learn/labels.frameworks_from`
      does not newly label a FastAPI repository and the valid benchmark's `framework_concepts` request
      does not gain `APIRouter` or `UploadFile`. Part (a) is reviewed again on this form.
    - Review 8 fixes the trace identity required by Amendment 18: every hop carries its path, start line
      and end line; selection uses that identity at the same hop index and keeps the call or operation
      line check. A parser function whose name or span another function in its file shares supplies no
      trace.
    - The current `call unresolved` statement is accepted. The E0 record lists the weak rows; matching
      that understands a Python receiver is engine work, not another rule in this producer.
    - The root-only CI failure of the committed unreadable-guard test is fixed in task 4.4 while preserving
      the refusal under root; it is not skipped.

Decided on the maintainer's instruction to proceed on 2026-12-12, after the final E0 pair exposed a
contradiction between the strict store rule and the comparator:

23. **Unclean engine work cannot answer.** A row is successful only when every engine invocation it stands
    on completed successfully over a whole graph. If the frontend dropped a file, or a failed build or
    query was recovered before the row was produced, the producer returns a failed annotation with the
    statement `engine work degraded` and a reason that distinguishes an incomplete graph from recovered
    engine work. It preserves the nonzero bytes, timing and exit evidence of the session, and its cache
    state is `not_stored`. It never renders `no source-to-sink path` or another empty result. The cache's
    strict clean-work rule and the comparator's rule remain unchanged: every successful answer must be
    served from the store in run 2 with equal bytes; failed rows may be rebuilt and are listed with their
    causes. Task 4.6 implements this test-first before task 4.5 is rerun.

Decided by the maintainer on 2026-12-12 after task 3.3 exposed a missing command and persistence contract:

24. **A persisted example bundle makes page and rerun independent of E1.**
    - Task 3.3 registers `ousast-hunt` as `openultrasast.hunt.cli:main`. It owns a versioned bundle under a
      run directory. `run.json` records schema version 1, the book digest, model name and version, temperature,
      maximum output tokens, adapter kind, sample count, and an arm table. Each arm entry records its mask and a
      reconstructible program description: `HuntProgram`, repository-tools on or off, `max_iters`, the JSON value
      returned by `dump_state`, and the `program_id` computed from that state and mask. An entries list maps one
      `(example id, arm)` pair to a content identifier and page digest. The index is the only way a user-supplied
      example or arm reaches a path; duplicate pairs or content identifiers are refused.
    - `examples/<content-id>.json` serializes the complete `ExampleRun`, the exact rendered inputs, annotation
      states and source digests. Its canonical bytes are UTF-8 JSON with sorted keys, compact separators,
      non-ASCII characters unescaped and one final newline. The content identifier is SHA-256 of those exact
      bytes; the payload contains no self identifier. `pages/<content-id>.md` is the immutable result of
      `render_page`, and its digest is SHA-256 of the exact UTF-8 Markdown bytes. Schema version, content digest,
      page digest, example and arm must agree before either command uses the bundle. Unknown versions and mixed
      or edited records are refused.
    - `ousast-hunt page RUN --example ID --arm ARM` resolves the unique index entry, verifies the bundle and
      writes the stored Markdown to stdout byte for byte. It starts no model, producer or engine.
    - `ousast-hunt rerun RUN --example ID --arm ARM --checkout PATH --ceiling-usd USD` verifies that the checkout
      is at the stored head, that `git status --porcelain --untracked-files=all` is empty, and that every stored
      source digest still matches. It reconstructs the recorded `HuntProgram`, loads the recorded DSPy state and
      refuses unless its computed `program_id` equals the record. It reuses the stored annotation rows, rendered
      inputs and annotation states, starts no producer or engine, and obtains exactly three new samples through
      `sampling.ask`.
    - A rerun creates an attempt-local empty DSPy response cache and passes no answer store. Before the first call
      it flushes a line naming the model, `samples=3`, the recorded provider-call ceiling for that program, and the
      required caller-supplied authorization ceiling; it does not call that ceiling a token-derived quotation.
      Every returned sample must have `source=model`, `dspy_cache_hits=0` and at least one provider call; otherwise
      the attempt is failed rather than called fresh. The fixture program has tools off, so its provider-call
      ceiling and observed call count are both three. Measured spend is recorded afterward.
    - A rerun never overwrites the original. It writes one content-addressed
      `reruns/<content-id>/<attempt-id>.json` and its rendered `.md` page, using create-only publication. The
      attempt records the original content ID, model/version/settings, ceiling, measured spend, answers and vote.
      The attempt identifier is SHA-256 of the finalized canonical attempt payload, excluding any self identifier;
      the JSON uses the same canonical bytes as an example. An existing identical file is an idempotent success;
      an existing different file is refused. No partial attempt is reported as complete.
    - The dependency direction is `pages`, `sampling` and `program` into `run_bundle`, then `run_bundle` into
      `cli`; neither the renderer nor sampling imports the persistence or CLI layer. E1 may later write the same
      bundle, but task 3.3 does not create an E1 manifest, run an E1 arm, start an engine or spend money in tests.
    - Task 3.3 may change `pyproject.toml`, `hunt/cli.py`, a new `hunt/run_bundle.py`, and focused CLI/bundle
      tests. A fixture bundle and DSPy scripted model must prove exact page display, selection of only the named
      example and arm, the cost line preceding any call, exactly three fresh samples, checkout/content refusal,
      and immutable separate attempt output.
    - Command exit 0 means the requested page was printed or the complete rerun attempt was published. Argparse
      usage errors, a non-finite or negative ceiling, an absent or ambiguous index entry, unsupported schema or
      program kind, digest mismatch, dirty/wrong checkout, program-ID mismatch and create-only conflict return 2
      with a bounded message on stderr, before model execution where applicable and without a traceback. An
      unexpected persistence/runtime failure returns 1 with its exception type only. Model or parse failures are
      retained as failed sample records and rendered by the existing page rules; they do not become clean answers.

