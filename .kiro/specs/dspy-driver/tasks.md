# Implementation Plan

Stage one of `dspy-driver`: the example book, the wiring, the cache, E0 and E1. Nothing beyond it
(Requirement 7). The work moves to a new machine before it starts, so task 1 makes the setup travel. A task
is done when its "Done when" line can be shown, and tasks 4.2 and 5.2 are done by a record that is read, not
by a green test.

- [x] 1. The example book, on any machine
- [x] 1.1 Write the book's manifest and its fetch command
  - The ten vulnerable changes as approved by the maintainer on 2026-11-30 ("Mixed, as proposed"), each with repository address, vulnerable and fixing revision, family, labelled file and lines, label source and the AI-written sign. Access control: triggerdotdev/trigger.dev, mage-ai/mage-ai, andrea9293/mcp-documentation-server, HHHHHejia/openniw, langflow-ai/langflow. Path traversal: lfnovo/open-notebook (the upload), hkuds/vibe-trading, dgtlmoon/changedetection.io, ulab-uiuc/tiny-scientist, naorsabag/openhop
  - One command clones every repository into a directory named by an environment variable, checks both revisions exist, and prints the size on disk. It reads nothing outside this repository: no local results directory, no git-ignored file
  - The loader refuses a repository that a reserved, admission or evaluation population names, using the guard the tree already has
  - Done when the command, run on a machine with an empty target directory, fetches all ten repositories and reports both revisions present for each
  - _Requirements: 1.1, 1.2, 1.3, 1.5, 1.8_
- [x] 1.2 Check every label by hand and add the ordinary changes
  - Each vulnerable label is read against its fix diff; openniw (label from a commit title) and vibe-trading (review pending) first. A label that does not hold is replaced from the candidate list of 2026-11-30 and the replacement is recorded
  - Two ordinary changes per repository from its own history, each read by hand: none touches authorization or file handling
  - The list of thirty goes to the maintainer; a change the maintainer names is added or its refusal recorded
  - Done when the maintainer has approved the list and the freeze has written the book's digest
  - _Requirements: 1.1, 1.4, 1.6, 1.7_

- [ ] 2. Abstract interpretation reaches the driver
- [x] 2.1 The prover's trace as a producer (P)
  - `trace` producer in the existing producer form: one `prove_change` per change, the traces of the changed function rendered as ordered text, or one cause from the closed list
  - First check in this task: whether the prover's coverage and degradation fields decide the cause per location; if they do not, the cause is "to be read" and the gap is reported, not papered over
  - Done when a fixture change with a known trace yields nonzero trace bytes with provenance, and each cause has a test that produces it
  - _Requirements: 2.1, 2.3, 2.4, 2.5_
  - _Boundary: hunt/annotations.py_
- [x] 2.2 Joern's results as a producer (P)
  - `joern` producer: the graph of the head revision once per revision, the `path` taint query and the `access_control` dominance query per changed function, rendered as ordered steps; "no path" is a result, "did not start" and "timed out" are failures
  - The record holds the image digest, the Joern version, the source bytes read, the exit status, start-up seconds and query seconds; the image is rebuilt from HEAD before the first recorded run
  - Done when, in the shipped image, one Python and one TypeScript fixture application with a known path traversal each yield a nonempty flow, and an engine made to exit nonzero yields a failed annotation
  - _Requirements: 2.2, 2.3, 2.4, 2.5, 2.6_
  - _Boundary: hunt/annotations.py_
- [x] 2.3 The cache through the memory store
  - Joern results keyed by repository, revision, path, function content, language, family, query, spec and image digests; model answers keyed by request digest, sample index and model version; both through the store's blob calls
  - Done when a second producer run on unchanged input starts no engine and returns the same bytes, and a changed query digest is a miss
  - _Requirements: 2.8, 5.7_
  - _Depends: roadmap step C1_
- [x] 2.4 The two inputs and the three masks
  - `FEATURE_NAMES`, `PRODUCERS` and `INPUTS` gain the two producers; the arms of E1 are masks over one stored table, so every annotated arm reads the same bytes
  - Done when a run with each of the three masks shows the expected inputs present and absent in its record
  - _Requirements: 2.7_
  - _Depends: 2.1, 2.2, 2.6, 2.8_
- [x] 2.5 The decisions of 2026-12-05 in the Joern producer
  - A changed decorator line is asked as the function it decorates; other lines outside every function keep the module-level rule
  - The closed cause list gains "function not found in graph" and "source could not be read"; the matching reasons map to them
  - Done when unit tests show both, one in-image case shows a changed auth decorator receiving its function's dominance answer, and no stored entry of an earlier wording is served (the producer version is part of the key)
  - _Requirements: 2.2, 2.3, 2.5_
  - _Design: Amendments 3 and 4_
  - _Depends: 2.3_
- [x] 2.6 Split the annotations module
  - `hunt/annotations.py` becomes the trace producer, the Joern producer and the cache, with no change of behaviour; the tests follow
  - Done when the whole hunt selection and the in-image tests pass unchanged in their assertions, and the public names other modules import still resolve
  - _Design: Amendment 6_
  - _Depends: 2.3, 2.5_
- [x] 2.8 Repeated method names resolve
  - For a named subject the producer also accepts Joern's numbered name (`value1`, `find2`) when the row's own lines match the asked span; a row of the other method of that name never resolves it
  - Done when unit tests show a setter beside its getter and an overload implementation resolving to their own rows, and an in-image TypeScript case shows the setter's and the getter's answers each on their own lines
  - _Requirements: 2.2, 2.5_
  - _Design: Amendment 10_
  - _Depends: 2.6_
- [x] 2.7 The declared language reaches the frontend
  - `cpg/backend.py` passes the declared language to `joern-parse`, so the frontend is no longer chosen by the commit's majority language; this is the one change this spec makes to the backend, by the maintainer's word of 2026-12-06
  - Done when an in-image test on a mixed repository (a Python file among a JS/TS majority) receives the Python function's flow, the open-notebook book example 89eac04c no longer fails `source_file_absent_from_graph`, and the engine's own tests still pass
  - _Design: Amendment 9_
  - _Depends: 2.4_
- [x] 2.9 A graph for the language of each asked file
  - The Joern producer builds a graph for the language of each file it is asked about, once per language in a change and reused for that change's rows, so no row is asked of a graph that cannot hold its file; the change's dominant language no longer chooses the build
  - Done when unit tests show a change with one Python and several TypeScript files starting one build per language and each row receiving its own answer, an in-image test shows the Python and the TypeScript row of one mixed change each receiving its flow, and the book's mage-ai vulnerable example (e16a6496) no longer reads "function not found in graph" for its labelled function
  - _Requirements: 2.2, 2.5_
  - _Design: Amendment 14_
  - _Depends: 2.7_

- [x] 3. Reading a run
- [x] 3.1 Three answers and a vote (P)
  - Ask a program three times with distinct sample indices; a location counts on two of three within ten lines; every answer and the agreement share are kept
  - First check in this task: three calls at the fixed temperature return three samples and not one cached answer; if not, use DSPy's rollout id
  - The stored answer's key is the digest of the rendered inputs the model receives, annotation bytes included, with the sample index and model version (design, Amendment 1)
  - Done when scripted answers give the expected votes, and a live probe of three calls (inside the E1 ceiling) shows three distinct request records
  - _Requirements: 6.3_
  - _Boundary: hunt/sampling.py_
- [x] 3.2 One page per example (P)
  - Label, each annotation with byte count and provenance, the answers, the vote, hit or miss; the miss causes the records decide are set, the two that need a person are marked "to be read" and counted apart
  - Done when golden pages on fixtures match for a hit, each decidable miss cause, and an ordinary change that drew a suspicion
  - _Requirements: 3.1, 3.2, 3.3, 3.4_
  - _Boundary: hunt/pages.py_
- [x] 3.4 Answers, vote and page joined
  - An example is found when at least two of its three answers hit the label by the existing metric rule (requirement 6.3 word for word); the vote stays as the agreement view on the page and counts suspicions on ordinary changes; a voted location shows every family its answers named
  - The annotation of the labelled function has one of four states in every arm: present, empty (the engine ran and found nothing), failed, masked; a miss also carries its answer-side cause (wrong family, wrong location, nothing named, to be read) in every arm, arm A included; the tally keeps both columns
  - An example with two or more failed answers of three is an instrument failure: shown, counted apart, not scored, and counted toward the rule of requirement 4.7; a failed answer is shown as failed with its code, never as "no findings"
  - The answer key gains the digest of the modules that decide what is stored (`hunt/program.py`, `hunt/hunter_tools.py`, `hunt/sampling.py`, `hunt/sampling_request.py`), by the maintainer's word of 2026-12-07; a test fails when one of them is not in the key
  - Done when golden pages show each annotation state and each answer-side cause, a table-driven test shows the hit rule on the cases where agreement and the label disagree, and the page is filled from `sampling.ask` and `sampling.vote` without a second rule
  - _Requirements: 3.1, 3.2, 3.4, 4.7, 6.3_
  - _Design: Amendment 15_
  - _Depends: 3.1, 3.2_
- [x] 3.3 Show a page and rerun one example
  - `ousast-hunt page` shows the page of an example and run; `ousast-hunt rerun` runs one example and arm again and states the cost before it starts
  - The run is Amendment 24's versioned, content-addressed `ExampleRun` bundle. `page` verifies and prints its immutable Markdown. `rerun` verifies the exact checkout, reuses the stored annotations, asks exactly three fresh samples, prints model/call count/caller ceiling before the first call, records actual spend, and writes a separate immutable attempt; it starts no producer or engine
  - Done when both commands work against a fixture run with the scripted model
  - _Requirements: 3.5, 3.6_
  - _Design: Amendment 24_
  - _Boundary: pyproject.toml, hunt/cli.py, hunt/run_bundle.py, tests/test_hunt_cli.py_

- [x] 4. E0, the delivery check
- [x] 4.1 The E0 command
  - Both producers over the frozen book, no model call, both API keys unset; the report per family and language of vulnerable examples whose annotation covers the labelled function, the causes for the rest, the count for ordinary examples, and the producer times
  - The cause table groups by the recorded reason, not only by the statement; each access-control example states whether the labelled function's guard is a decorator (design.md Amendment 11)
  - An annotation that is empty (the engine ran and found nothing: "no source-to-sink path" beside an empty dominance list, a trace with no step) does not cover the labelled function and is counted apart from a failed one (design.md Amendment 15)
  - The image carries a stamp written at build time; the run refuses when `OUSAST_ENGINE_IMAGE_DIGEST` does not match it (design.md Amendment 8)
  - Done when the command runs on a fixture book and its report shows every field
  - _Requirements: 5.1, 5.2, 5.3, 5.5, 5.6, 8.5_
- [x] 4.2 Run E0 and read it
  - The run on the frozen book in the shipped image; then the same run again
  - A family with fewer than four of five covered is reported not ready, with its examples and causes handed to `engine-change-scoped-analysis`
  - Done when the E0 record is published with the book's digest, the readiness of each family is stated, every successful answer in run 2 came from the store with the same bytes, and rebuilt failed sessions and their causes are listed
  - _Requirements: 5.2, 5.4, 5.5, 5.7_

- [x] 4.3 Diagnose the first E0 run
  - For each of the ten vulnerable examples: why the trace reads "to be read" or the Joern answer is empty or failed, from the source at the labelled function and the recorded row; which misses are limits of the instrument as specified (sink in a callee, source is a parameter, call depth 0) and which need engine work
  - For the failed engine sessions (engine exit 1, timeout): the cause of each, and whether it is deterministic on the closed inputs or depends on the machine
  - No model call, both API keys unset, book only; no change to the producers in this task
  - Done when a cause table per example and per failed session is written beside the E0 record and the maintainer has read it
  - _Requirements: 5.2, 5.4, 5.5_
  - _Design: Amendment 17_
- [x] 4.4 The producer levers of Amendments 17 to 22
  - (a) Route-handler parameters as taint sources in the hunter's Joern producer only. FastAPI registrars come from a producer-owned table; the scan request, shared framework labels and valid-benchmark concepts stay unchanged. In-image tests use fixtures shaped like open-notebook and changedetection, and one ordinary-shaped fixture that must stay without a flow. The access-control names withdrawn by Amendment 19 are not added
  - (b) Engine failures named by their real cause ("engine out of memory"), the exception line kept, no other call's exit status on a timeout row, a failed overlay ends the session; no failure is stored
  - (c) The trace producer states positive facts only: an accepted `call unresolved` statement or an instrument failure. Every trace hop carries its path and exact function span; selection matches that identity at the same hop index, keeps the call or operation line check, and refuses ambiguous parser names or spans. Everything the prover merely failed to find reads "to be read"
  - (d) The image stamp in the Joern cache key covers the engine path only; the driver and the package have their own digest in the record; E0's report prints the operation a covering annotation names; the progress line prints wall seconds; the answer key holds `annotations/cache.py`, `model/taxonomy.py`, `preprocess`, `source`
  - (e) The Joern cache key derives the producer's project-code digest from the static transitive import closure of the annotations package, including package initializers and imports inside functions or `TYPE_CHECKING`, instead of a hand-maintained module list
  - Done when each part is reviewed and the in-image suite passes on the rebuilt image
  - _Requirements: 2.2, 2.3, 2.5, 2.6, 5.5, 5.6_
  - _Design: Amendments 17 to 22_
  - _Depends: 4.3_
- [x] 4.5 The pair of E0 runs on the final image; task 4.2 closes on it
  - _Requirements: 5.2, 5.4, 5.7_
  - _Depends: 4.6_
- [x] 4.6 Fail answers that stand on unclean engine work
  - A row over an incomplete graph or over an engine invocation that failed and was recovered is failed with the statement `engine work degraded`; its recorded reason distinguishes the incomplete graph from recovered engine work, and its bytes, timing and exit evidence remain visible
  - The row is never empty or present, is never stored, and the comparator treats its second-run rebuild as a failed row while still requiring every successful answer to be a byte-identical cache hit
  - Done when tests first fail on both a dropped-file graph and a recovered build, then pass with `ok=false`, `state=failed`, `cache=not_stored`, a closed reason and no clean-looking zero; the focused cache, failure and E0 comparison suites pass and an independent reviewer approves
  - _Requirements: 2.3, 2.5, 5.7_
  - _Design: Amendment 23_
  - _Depends: 4.4_
- [x] 4.7 Keep exit evidence local to a row with no query
  - When a row reuses a healthy engine session but starts no question of its own, it reports the
    successful startup/census exit rather than a prior row's query exit; a row over a failed shared
    build continues to report that build's decisive status
  - Done when a test first reproduces a nonzero query exit on one row followed by an absent-from-graph
    row with no new engine call, then proves the second row reports exit 0 without changing its reason,
    shared input bytes or row-local query time
  - _Requirements: 2.4, 2.5, 5.6_
  - _Design: Amendments 18 and 20_
  - _Boundary: hunt/annotations/engine_row.py, hunt/annotations/shared.py, tests/test_hunt_annotations_joern.py_
  - _Depends: 4.6_
- [x] 4.8 Refuse a PHP shard that produced no fresh graph
  - Every whole-tree, selected-file or remainder frontend invocation must produce the graph consumed by
    its own overlay; an exit-0 remainder that writes no graph never reuses or overlays an earlier
    whole-tree graph
  - Done when a test first proves that a missing remainder output opens the prior graph, then proves no
    overlay or successful build uses it and the resulting failed annotation remains `not_stored`
  - _Requirements: 2.3, 2.4, 2.5_
  - _Design: Amendments 18 and 23_
  - _Boundary: cpg/backend.py, tests/test_cpg_backend.py, tests/test_hunt_annotations_failures.py_
  - _Depends: 4.7_
- [x] 4.9 Name a clean multi-shard PHP graph as incomplete
  - A PHP build whose shard frontends and overlays all exit successfully retains the census and source
    bytes of every shard; because it is not one whole graph, the producer reports `graph_incomplete`
    and `engine work degraded`, never generic `engine_failure`
  - Done when a clean two-shard test first reports `engine_failure`, then reports nonzero combined source
    bytes, exit 0, `cache=not_stored` and the Amendment 23 incomplete-graph cause without changing
    single-shard census behavior
  - _Requirements: 2.3, 2.4, 2.5_
  - _Design: Amendment 23_
  - _Boundary: cpg/backend.py, hunt/annotations/engine_session.py, tests/test_cpg_backend.py, tests/test_hunt_annotations_failures.py_
  - _Depends: 4.8_
- [x] 4.10 Refuse a structurally malformed E0 record
  - The E0 comparator validates the nested record shapes it consumes; valid JSON with a malformed
    summary, row, session or cache structure is an input refusal with exit 2 and a bounded
    `E0 compare:` message, never an exit-1 traceback
  - Done when a test first reaches comparison with a malformed nested value and raises an uncaught
    exception, then proves bounded exit 2 while the existing valid pair and invalid-JSON cases retain
    their behavior
  - _Requirements: 1.7, 5.7_
  - _Design: Amendment 18_
  - _Boundary: benchmarks/driver/e0_compare.py, tests/test_driver_e0_reading.py_
  - _Depends: 4.9_
- [x] 4.11 Split E0 session counts between head and fixing revision
  - Every shared E0 session summary states the total sessions started and separates those for the head
    revision from those for fixing-revision checks; the recorded-cause breakdown remains beside them
  - Done when a fixture containing both sides first renders only the combined count, then the CLI,
    Markdown and comparator formatter all render the same explicit head/fix split
  - _Requirements: 5.6, 5.7_
  - _Design: Amendment 19_
  - _Boundary: benchmarks/driver/e0_report.py, tests/test_driver_e0_reading.py_
  - _Depends: 4.10_
- [x] 4.12 Keep a refused file out of prover symbol resolution
  - When the OS refuses one product file, `prove_change` retains the file's `source could not be read`
    degradation and builds its symbol index from the remaining readable files; the later resolution pass
    never rereads the refused file as an uncaught `PermissionError`
  - Done when a root-safe test first makes one exact real file read raise `PermissionError` after another
    source was read, then proves the change returns its degradation without a traceback
  - _Requirements: 2.3, 2.5_
  - _Design: Trace producer failure contract_
  - _Boundary: hunt/producers.py, tests/test_hunt_prover.py_
  - _Depends: 4.11_

- [ ] 5. E1, the baseline
- [ ] 5.1 The E1 manifest and its refusals
  - One registered manifest: the book's digest, the three masks, model and version, three samples, the 10 USD ceiling, the mark; a second difference between arms, a reserved repository, or a missing registration refuses the run; the ceiling stops it and keeps its records; an arm with more than one instrument failure in ten is "not read"
  - The annotated table is computed once with the cached Joern producer and stored; every arm renders from that stored table, so the arms read the same bytes. `runner.py` and `ablation.py` may be changed for this and for accepting the three arms without a `full` arm; a run computes only the producers whose inputs its mask shows (design.md Amendment 12)
  - Done when each refusal and the stop have a test with the scripted model, a test shows the engine is started once for the three arms and not at all for arm A alone, and the bytes of each annotation input are equal across the arms that show it
  - _Requirements: 4.1, 4.2, 4.3, 4.6, 4.7, 8.1, 8.2, 8.4_
  - Suspicions on ordinary changes: the share of ordinary changes with at least one voted location is the headline; the count of locations beside it merges voted lines within ten lines of each other in one file (design.md Amendment 16)
- [ ] 5.2 Run E1 and read it
  - The three arms over the ready families of the book; counts, paired differences and top-K per arm with the per-example table; the pages; "to be read" causes set by a person
  - The mark per family: the annotated arm finds at least two more of five than the arm without, with no more suspicions per ordinary change
  - Done when the record is published under `benchmarks/measurements/` with the proof that every input was read, the mark is stated met or not per family, and one dated decision line is written
  - _Requirements: 4.4, 4.5, 4.8, 6.1, 6.2, 6.4, 6.6, 6.7, 6.8, 8.3_

- [ ] 6. Close the stage with the maintainer
  - The E1 result and its pages go to the maintainer. If a family met the mark, the next stage is opened by a dated amendment of the requirements that cites this result. If none did, the strategy experiments stop and the miss causes are the result
  - Done when the maintainer's decision is recorded in the requirements
  - _Requirements: 6.5, 7.2, 7.3, 7.5_

## Implementation Notes

- 2.2 (2026-12-05): the engine scripts answer about a superset of the question (`filename.endsWith(file)`, any
  method of that name, the whole file when the name is empty). A producer must check each returned row's own
  file and line against the asked span; checking the shape of the answer is not enough. Three reviews were
  rejected on this before a debug pass named it.
- 2.2, open for the maintainer: (a) a changed line outside every function, decorator lines included, takes only
  module-level rows, so a changed auth decorator reads "no source-to-sink path" and an empty dominance answer;
  (b) a sink in a callee is not credited to the caller (`callDepth` 0); (c) unresolved function and unreadable
  source both map to the cause "engine did not start"; (d) the image digest is read from
  `OUSAST_ENGINE_IMAGE_DIGEST` and is for task 4.x to enforce.
- The machine of 2026-12-05: `docker` is rootless podman (`userns = "keep-id"` in containers.conf, or set `PODMAN_USERNS=keep-id`), `/tmp` is a 1 GB tmpfs
  (run pytest with `TMPDIR` on disk), and the whole suite takes about 85 minutes.
- The book and the pair catalogs (maintainer, 2026-12-05): four book examples are advisory-fix pairs by design
  (`changedetectionio-static-content-9d38b45`, `openhop-filepath-c8190fb`,
  `langflow-get-flow-by-id-or-endpoint-name-2c9f498`, `tiny-scientist-review-paper-7fd4287`).
  `tests/test_advisory_fix_pairs.py` accepts a book row only when its case id is a pair name of that catalog.
  These four pairs may never feed compilation or case memory of the driver; the stage that opens either must
  enforce it before its first run.
- Maintainer decisions of 2026-12-05 (question menu), recorded in design.md "Amendments": cache deterministic
  failures; keep the stricter store rule and read its count in E0; the model-answer key covers the rendered
  inputs (3.1); two new cause statements and decorator lines belong to their function (2.5); call depth stays
  0 until E0; `annotations.py` is split after 2.3 (2.6). Open point (a) and (c) above are thereby decided,
  (b) waits for E0.
- 2.3 (2026-12-06): approved on the fourth review, after a debug pass. Three reviews were rejected on one
  class: an input that changed the answer but was not in the key (failures, the build language, the process
  environment). The key listed known inputs while the engine read open sets. The repair closes them by
  construction: a constructed engine environment that is itself a key part, a raw export of the keyed commit
  for a clean checkout, UTF-8 on the process edge (design.md Amendment 7). Lesson: a cache key cannot be
  completed by listing; hand the engine only what the key names.
- 2.3, open for the maintainer before E0: (a) `joern-parse` picks the frontend by the majority language of
  the commit. Measured in the image on the book: open-notebook 89eac04c (path family, vulnerable; 101 Python
  to 195 JS/TS files) and its ordinary change f0ca1382 fail `source_file_absent_from_graph`, exit 0, and the
  failure is stored. No other book example is affected. The fix is in `cpg/backend.py` (pass the language);
  the stored entries are voided by it because the backend's digest is in the key. Until then the path family
  can reach at most 4 of 5 in E0. (b) The export lives under TMPDIR, which in docker-compose is the 4 GB
  RAM-backed `/work` inside the 6 GB limit; the free-space check prevents a full tmpfs, not an out-of-memory
  kill; langflow is about 200 MB. Stale `ousast-export-` and `ousast-home-` directories of a killed process
  are not swept.
- 2.3, for task 2.6 (text and small points, no behaviour): the JVM takes `user.home` from the password file,
  not from the constructed HOME, so "an empty HOME holds nothing to read" is true only in the image; the
  `joern --help` availability probe runs with the outer environment outside the meter (its yes or no cannot
  reach a stored row); the export time is in no row column.
- 2.5 (2026-12-06): approved on the second review. The first was rejected on a decorated TypeScript method:
  Joern starts such a method at its first decorator line, a Python function at its `def`. Lesson: a rule
  about lines must be checked against what the engine reports for each language, in the image.
- 2.5, open for the maintainer: (a) the dominance answer does not credit an auth decorator: a changed
  `@login_required` line reads "guard dominates no", so an added and a removed decorator read the same
  (needs `dominance.sc`, outside this spec; it bears on the access-control family in E0); (b) a TypeScript
  setter that shares its getter's name, and every repeated method name, is `value1`, `find2` in Joern and
  `value`, `find` in the source ranges, so the name match misses and a false "function not found in graph"
  is stored (rule of task 2.2); (c) E0's cause table must split "function not found in graph" by
  `provenance.joern.reason`; (d) a parse failure, `empty_source` and `head_mismatch` still read "engine did
  not start", and a Python-side OSError inside `backend.build` reads "source could not be read"; (e) the old
  cause list still stands in requirements.md 2.3, design.md "Producer `joern`" and brief.md; (f) a changed
  line inside an arrow written in a decorator's arguments is asked as the decorated function.
- 2.6 (2026-12-06): approved on the first review. `hunt/annotations.py` is the package `hunt/annotations/`
  (trace_producer, shared, engine_edge, commit_export, engine_session, asked_subject, engine_answers,
  engine_row, cache_key, cache), tests in `tests/test_hunt_annotations_*.py` with
  `tests/hunt_annotations_fixtures.py`. The one change of behaviour: the cache key gains the part `modules`,
  the digest of every module of the package, listed by the package itself. Names several parts read are
  read as `shared.NAME`; a test patches `shared`, never the copies the package re-exports.
- 2.6, open: `test_a_changed_key_part_is_a_miss[language]` and `[family]` do not isolate their key part
  (so before the split too); `cpg/session.py`, `cpg/artifact.py` and `hunt/producers.py` are on the Joern
  path and not in the key (so before the split too; for the maintainer); the "File Structure Plan" of
  design.md still names the single file.
- 2.8 (2026-12-06): approved on the third review. Measured in the image: the JS/TS frontend numbers a
  repeated method name within one scope (`value1` for a setter after its getter, `find2` for an overload
  implementation); Python numbers nothing. `taint.sc` filters by the function name it is sent (and keeps
  methods lying inside those by lines), so the producer sends the graph's name; the key holds the question
  as asked. A subject resolves by position first (a row that starts on the subject and reaches its end;
  earliest end, then earliest start, then the exact name), then by an exact-name row that holds its first
  line. Lesson: a name match alone can give a false clean answer, which is worse than a false failure; and
  the gate now runs the complexity check explicitly
  (`ruff check --select C901 --config 'lint.mccabe.max-complexity=10'` on the files a task touched), since
  plain `ruff check` does not enforce the cap of code-standards.md. Over the cap elsewhere in `hunt/` on
  2026-12-06, none touched by tasks 2.2 to 2.8: `book.py` `_check_change` (17, task 1.x of this spec),
  `program.py` `render_rows` (11), and functions in ablation, accept, propose, prover, report and rounds.
- 2.8, open: (a) the fallback could read clean only if a frontend drops a method while a same-named method
  touches its first line (not measured; for the maintainer); (b) ordering by start before end would be
  weakly safer in one unmeasured shape; (c) tests do not pin `_numbered`'s form (leading zero, any suffix);
  (d) text in `shared.py` and `asked_subject.py` states the taint script's name rule more narrowly than the
  script behaves; (e) the name sent is in no provenance column (task 2.4 owns the columns).
- 2.4 (2026-12-06): approved on the first review. `PRODUCERS` is the four repository producers plus `TRACE`
  and the store-less `JOERN` (resolved lazily, since the annotations package imports producers);
  `with_joern_cache(store)` swaps in the cached producer; the inputs `trace` and `engine_flows` follow
  `obligations`. The arms are masks by producer: A drops trace and joern, B drops joern, C drops trace. Arm
  A's prompt is byte-identical to the prompt before this task. A failed Joern annotation shows the hunter
  its closed-list statement, never the raw reason.
- 2.4, open for the maintainer before 5.1: (a) the E1 run path (`runner.hunt_change` through
  `ablation.run`) recomputes the rows in every arm with the store-less `JOERN`; "masks over one stored
  table" holds in a test, not in that path, and no task owns the wiring (`runner.py` and `ablation.py` are
  "used as built"); `ablation._validate` also requires a `full` arm with an empty mask; (b) `program.py`
  changed beyond "INPUTS gains two rows" (a renderer for the annotation inputs, `render_rows` split under
  the complexity cap); (c) every hunt run now proves the change and starts Joern for each change, uncached,
  arm A included; program ids of masks that keep the two inputs changed, so earlier runs are recomputed,
  never served stale; (d) a column mask on `feature.joern.dominance` alone does nothing; the record has no
  `inputs_absent`; a failed trace row shows an internal reason code to the model.
- 2.7 (2026-12-07): approved on the first review. `cpg/backend.py` passes `--language` to `joern-parse`:
  python is `pythonsrc`, java `javasrc`, c and c_cpp `newc`, php `php` (the values joern-parse guesses for a
  one-language tree; `python` and `java` would name frontends that are absent or wrong). A declared
  language with no value is refused, not guessed. A declared build keys its one frontend. Open point (a) of
  the 2.3 notes is closed: open-notebook 89eac04c and f0ca1382 build a Python graph.
- 2.7, measured for E0: open-notebook 89eac04c reads "no source-to-sink path" with an empty dominance
  answer for the labelled `create_source`: its input is a FastAPI `Depends` parameter (not a source with
  parameterSources false) and the `open` sink is in the callee `save_uploaded_file` (call depth 0,
  Amendment 5).
- 2.7, open for the maintainer before E0: (a) the producer builds one graph per change, for the change's
  dominant language, each file counted once for added and once for removed lines, ties broken by the
  alphabet. The book's mage-ai vulnerable example (access control, `mage_ai/server/terminal_server.py`,
  `open`) changes one Python and one TSX file, ties 2:2, builds typescript, and will read "function not
  found in graph"; so Amendment 9's "no other example" does not hold; (b) the documented in-image recipe
  for the Joern tests uses `bash -lc`, whose login shell drops `/opt/joern-cli` from PATH: "5 passed, 28
  skipped in 0.36s" looks clean and tested nothing; `bash -c` runs them (33 passed);
  (c) `benchmarks/ranking/position.py` with a recipe whose language is "python, typescript" now records a
  named refusal where it built a JS-only graph; (d) seven functions of `backend.py` are over the complexity
  cap, none touched here.
- 3.2 (2026-12-07): approved on the first review. `hunt/pages.py` renders one Markdown page per example and
  arm from stored records only; it reuses `program.render_rows`, `labels.label_rows` and
  `metric.search_outcome`, never votes and has no hit rule of its own; a raw reason is shown up to its
  first colon. The causes the records decide, in this order: no annotation, wrong family, wrong location;
  otherwise "to be read".
- 3.2, to do when 3.1 is joined (owned here): `Answer` has no field for a failed call, so a failed sample
  would read as "no findings" or "could not be parsed"; add it with a golden. Small wording points of the
  review: quote the trace's own "to be read", the "changed lines at head" label, a fence longer than any
  run of backticks in the text, the vote line of an instrument failure.
- 3.2, open for the maintainer before E1: (a) a Joern row reading "no source-to-sink path" beside an empty
  dominance list (the measured open-notebook row) counts as an annotation, so a miss on it reads "to be
  read", while E0 will count it as not covering the function; requirement 2.3 and design "Pages" read one
  way, design "Producer joern" the other; (b) which family a voted location carries when the answers
  disagree; (c) arm A's misses are all "no annotation", the answer-side cause kept under "also holds" and
  dropped by the tally; (d) an example whose three answers all failed is still scored.
- 3.1 (2026-12-07): the code is approved on the second review and committed; the task stays open until
  the live probe of its "Done when" has run on the maintainer's word
  (`python -m openultrasast.hunt.sampling probe`, three calls, cost bound printed first). The first review
  was rejected on two ways the answer store could hold a wrong answer: the samples of a tool program
  shared the record of shown lines, and the request digest listed parts. Now each sample starts with a
  fresh record, and the digest is taken from the request DSPy prepares (`sampling_request.py`), minus the
  rollout id and the credentials. The sample index reaches DSPy as a rollout id derived from the answer's
  key. Lesson, again: take a key from what is sent, never from a list of what is thought to matter.
  During the first review one request with a placeholder key reached the provider (refused, nothing
  billed); tests and experiments of this code run with sockets blocked.
- 3.1, to do in the runner wiring (5.1): pass the verified `origin@head` of a fresh worktree as the
  checkout; set `LITELLM_LOCAL_MODEL_COST_MAP=true`; refuse `headers`, `extra_headers` and `n` above 1 in
  `ask` (all headers are dropped from the digest); make the digest run stop at DSPy's `execute` and check
  each sample's rollout id in its history; tests that kill the removal of the `adapter` and `program`
  parts, and one with the default adapter.
- 3.1, open for the maintainer: (a) our own code (`program.check`, the tools) is not in the answer key: an
  edit serves findings stored under the old code; a module digest closes it and voids stored answers on
  every edit of those files; (b) the temperature of E1: at 0 the three requests may return one text.
- 2.9 (2026-12-07): approved on the first review. A graph is built for the build group of each asked
  file's language, at most once per group per change, lazily; the groups are derived from the backend's
  own routing (javascript and typescript are one jssrc2cpg build, c and c_cpp one `newc` build); the specs
  still follow the asked file's own language. The export of the keyed commit is shared by the builds of a
  change and no build writes to it. A failed build is attempted once per change, fails only its own
  language's rows and is never stored.
- 2.9, measured for E0: mage-ai e16a6496, `terminal_server.py` `open`: ok from a Python graph (4,461,304
  bytes, start-up 154 s, query 153 s, memory peak 2.5 GB), "no source-to-sink path", dominance names the
  database query at line 71 with "guard dominates no". The function has no decorator; its auth is an
  in-body conditional skipped when the key or token is absent, before the terminal opens at line 90.
- 2.9, for E0's report: start-up seconds repeat on every row of a session, and rows after a failed build
  carry that build's exit status; count both per session. On the 4 GB RAM-backed `/work` of docker-compose
  a mixed change holds the export and one graph per language (234 MB on mage-ai).
- 3.1, the live probe (2026-12-07, on the maintainer's word; key set for the two commands only): model
  `deepseek-flash` through `dspy.LM`, a new empty response cache each run. At temperature 0.0 and again at
  0.7: three requests, three provider responses with three distinct response ids, three distinct rollout
  ids and DSPy cache keys, no cache hit; spent 0.000141 and 0.000137 USD against a stated bound of
  0.000401. So three calls are three samples and not one cached answer, and the task is closed. The three
  texts were equal in both runs ("Blue"): the probe's one-line prompt has one likely answer, so it does
  not show whether a higher temperature spreads the answers of a hunt; that is still to be read from E1.
  The model reasons before it answers: 18 to 21 reasoning tokens were billed beyond `max_tokens` 16, so a
  token cap does not bound the cost of a call on this model.
- 3.4 (2026-12-07): approved on the first review. `pages.page_inputs(predictions)` fills the page from
  what `sampling.ask` returns; `sampling.found` applies the metric's rule to each answer (two of three);
  the vote is the agreement view. The page takes the annotation state per producer as given and refuses a
  "masked" that does not fit the arm; the rule for the state is `hunt/annotation_state.py` (task 4.1). The
  answer key holds the digest of `hunt/program.py`, `hunter_tools.py`, `hunt/sampling.py`,
  `hunt/sampling_request.py` (and the split-off vote module), so every answer stored before is void.
- 3.4, to do in 5.1: check the given state against `annotation_state.labelled_state(rows)` and pass
  "masked" for the producers the arm's mask drops; one shared constant for the order of states; read the
  module bytes of the answer key once at import, not at each `ask` (a live-mounted source edited during a
  run would otherwise key old code's answers under the new digest).
- 3.4, open for the maintainer: (a) the vote counts each named line as a location, so answers at lines 12
  and 13 of an ordinary change are two suspicions (so since 3.1); E1 reports suspicions per ordinary
  change; (b) a miss whose answers decide nothing reads answer-side "to be read" in every annotation
  state, and the tally does not split those by state; (c) on the answer path but not in the key:
  `annotations/cache.py` (stored body), `model/taxonomy.FAMILY_IDS`, `preprocess`/`source` behind the
  tools.
- 4.1 (2026-12-07): approved on the first review. `python -m benchmarks.driver.e0 --store S --out O` in
  the image; the single rule for the state of an annotation is `hunt/annotation_state.py`. The image stamp
  (Amendment 8) is a digest of the files under the engine, the JDK, the Python environment and the driver
  code, written at build time; an image cannot hold its own id, so `OUSAST_ENGINE_IMAGE_DIGEST` names the
  stamp digest (`python -m benchmarks.driver.image_stamp show`) and the Joern cache key carries it. The
  run refuses with exit 2 on a key with a value, a stamp that does not match, code outside the stamped
  roots, an absent guard, a book that is not the frozen one, a missing clone.
- 4.1, how 4.2 is run: image rebuilt from committed HEAD and pinned by id for both runs; plain
  `docker run --network none --memory 4g -w /app`, not docker-compose (its `/work`, its tmpfs TMPDIR, its
  6 GB limit and its key pass-through do not fit); clones writable; store and scratch on disk; guard
  sources mounted read-only; same heap and JAVA_TOOL_OPTIONS in both runs; a separate `--out` per run.
- 4.1, open for the maintainer: (a) readiness is stated per family and producer; requirement 5.4 reads
  as one verdict per family; (b) the trace producer never puts out an empty trace: each of its cause
  statements counts as failed; (c) a path example with a dominance answer and no flow counts as covered.
- 4.1 follow-up (2026-12-07), approved: a run with a change not measured exits 3 and reads "not
  measured" (0 measured, 2 refused before start, 1 crash); the engine programs and java must resolve
  inside the stamped roots and PYTHONPATH must be unset; the annotation digest covers each row's success
  flag and reason code; the guard refuses when one of its sources is missing; readiness is one verdict
  per family over any annotation, with counts per producer (Amendment 16); `annotation_state.covers` is
  the one coverage rule.
- For reading 4.2: a path example is covered only when a listed sink call sits in the labelled function
  itself and request data reaches it (the producer keeps flows whose sink is in the asked function; call
  depth 0; parameters are not sources). A handler that passes the path to a helper, a helper that builds
  or checks a path, and a handler whose path arrives as a route parameter can at most read "dominance
  only". "No labelled row" would read measured and failed, not "not measured"; the candidate walk always
  adds the fix site, so it does not arise on this book.
- 4.2, first run (2026-12-07, image stamp 5d2b29e0..., commit 79597db8, no network, no key): exit 0,
  30 changes measured, wall 12347 s, 191 engine processes. Access control 2 of 5 covered (trace 2, Joern
  1), path 0 of 5: both not ready. Trace "to be read" on 8 of 10 vulnerable examples; Joern empty on 7,
  failed on 2 (trigger.dev timeout, langflow exit 1), present on 1 (mage-ai, a dominance answer, no
  flow). Of 62 Joern rows: 39 stored, 9 `engine_exit_1` and 8 `engine_timeout` not stored, 4 language not
  supported, 1 `ValueError`, 1 answered and not stored. The second run was stopped at 20 of 30 changes by
  my error (I did not check the clock before stopping it); it had rebuilt every failed session at full
  cost, so "the second run started no engine" cannot hold while failures are not stored. Task 4.2 stays
  open. The record is kept outside the repository until the pair of runs is done.
- For the driver's progress line: its seconds add the checkout, the rows, the trace and the engine times,
  which overlap; the record and the report hold the parts and the wall time.
- 4.3, diagnosis of the first E0 run (2026-12-07; written beside the record, outside the repository:
  `examples.md` and `sessions.md`; no model call, recorded results reproduced first):
  - Path 0 of 5 is what the instrument gives as specified: at call depth 0 with parameters not counted
    as sources, no labelled function holds a spec source and a spec sink joined by data. No spec name is
    missing. Parameter sources for route handlers reach 2 (open-notebook, changedetection); callee sinks
    and flow through the function reach tiny-scientist and openhop; vibe-trading stays out.
  - Every trace "to be read" is written at `trace_producer.py:133`: the producer looks for a cause in the
    prover's `degradations`, and the prover writes its reasons only into whole-change counts, so the
    closed cause list is not reachable on real prover output.
  - The two covered access-control examples are covered by annotations about another operation
    (trigger.dev: traces of other files' `action`; mage-ai: the OAuth lookup at line 71).
  - All nine failed engine sessions ran out of resources; none is an engine error: the 2 GB heap, the
    4 GiB container shared with the 848 MB driver process, astgen above 4 GB on trigger.dev. The eight
    timeout rows follow from a heap failure in the overlay step: the backend keeps the raw graph and the
    census then hits the 300 s query limit. Memory failures exit 1 like any other, so an exit status does
    not separate deterministic from machine-dependent failures (Amendment 17 assumed it does). A timeout
    row carries the exit status of an earlier call (`engine_edge.py:144-145`). The build logs keep the
    last 400 characters of stderr, so the out-of-memory line is lost.
  - The `ValueError` row: the tree-sitter TSX grammar rejects valid text in `page.tsx`; the producer
    words it "engine did not start". The four "language not supported" rows are Markdown files.
- Maintainer decisions of 2026-12-10: keep Requirement 5.4 and do engine work before E1 when no family is
  ready; remove the shared FastAPI framework row and give the hunter producer its own registrar table;
  accept the current `call unresolved` statement and list its weak E0 rows; fix the root CI case in 4.4.
  After the E0 pair, each of the six small review findings in the handover becomes its own test-first
  commit. Of the four earlier questions, only the 300-second query limit is opened as work. The confirmed
  order is the one recorded in the handover; keeping the older handover page and an idle host were not
  confirmed.
- Task 4.4 completion gate, 2026-12-10: all part reviews and the documentation re-review approved; the
  rebuilt image passed 32 tests; the strict non-Docker suite passed 8,148 tests with 49 skips and 32
  Docker deselections; Ruff, mypy, compileall, CLI boot, detection, map and pair gates passed. The local
  sandbox instrument required a temporary virtual environment that exposed the resolved uv Python,
  Chromium, Ruff, dependencies and repository source; all 53 sandbox tests passed in that instrument.
- 4.5, final pair (2026-12-11, commit a6ebe058, image 8a30ca6d): both runs exited 0 and read nonzero
  inputs; access control covered 2 of 5 and path covered 1 of 5, so neither family is ready. The official
  comparator exited 1 because two successful empty rows stood on graphs whose frontend dropped files.
  Their annotation digests were equal, but the strict clean-work rule correctly left them `not_stored`.
  Task 4.6 and Amendment 23 repair the row semantics before the pair is rerun; the existing pair does not
  close 4.2 or 4.5.
- 4.6 (2026-12-12): approved on review round 2. Joern producer version 5 turns an apparent answer over an
  incomplete graph or recovered engine call into the failed statement `engine work degraded`, with the
  stable reasons `graph_incomplete` and `engine_recovered`; the nonzero bytes, timing and exit evidence
  stay visible and the row remains `not_stored`. A real two-run E0 fixture proves the rebuilt session is
  listed and excluded from the comparator's answered set. The parent completion gate passed 187 tests,
  Ruff format/check, C901 at 10 and mypy over 317 source files; it read nonempty production and test inputs.
- 3.3 (2026-12-12): freshness and publication are separate. A returned sample is fresh only with
  `source=model`, zero DSPy cache hits and at least one observed provider call; zero-call model failures
  stay unchanged and render on a canonical attempt marked `status=failed` and
  `failure=non_fresh_samples`. Validate persisted text before canonical UTF-8 encoding, and prove a
  resolved checkout path is contained before reading it.
- 4.10 (2026-12-12): validate every E0 comparator field before use, including mapping keys that later
  become output. Rejected persisted text is bounded, nonempty printable single-line data and is never
  echoed; nullable producer fields remain nullable where the comparator already supports that shape.

