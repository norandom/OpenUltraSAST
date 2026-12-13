# Requirements Document

## Introduction
This specification addresses the one engine item opened after the governed E0 pair: the repeated 300-second standalone census timeout that prevented the vulnerable Langflow path case from reaching its row questions. It makes the complete census obtained while building and preparing a graph reusable by the E0 producer, without weakening whole-repository analysis or failure visibility. It does not claim a detection-quality or recall gain.

## Boundary Context
- **In scope**: a complete census attached to each successful engine build; equivalent single-graph and aggregate shard evidence; E0 consumption without a separate census-only graph reopen; explicit failure for unread, malformed, missing, or partial evidence; shipped-image regression evidence for the frozen Langflow case.
- **Out of scope**: raising the 300-second query ceiling; the separate 900-second Trigger.dev frontend-build ceiling; a per-language session budget; query batching, streaming, or evidence-pass changes; the brief's other carried engine items; E1, DSPy compilation, model calls, and any recall claim.
- **Adjacent expectations**: existing input-read proof, whole-repository graph semantics, row-query behavior, cache safety, and failure classifications remain binding. The `dspy-driver` workflow may consume the repaired E0 evidence only after this specification is implemented and validated; it does not start E1.

## Requirements

### Requirement 1: Complete Build Census
**Objective:** As an engine consumer, I want every successful build to expose complete census evidence, so that later work can verify what the engine read without reopening the graph solely for a census.

#### Acceptance Criteria
1. When a supported-language graph build succeeds for nonempty input, the OpenUltraSAST engine shall provide a census containing the graph file names, file count, method count, call count, applied overlays, observed worker maximum heap, and shard count.
2. When the engine provides a build census, the OpenUltraSAST engine shall bind that census to the same graph build used by later questions.
3. When the build input contains included source files, the OpenUltraSAST engine shall record a nonzero byte size obtained by opening at least one included source file before accepting the build census.
4. If a required census field is absent, malformed, or inconsistent with the graph build, the OpenUltraSAST engine shall reject the census as incomplete rather than treating the graph as clean.

### Requirement 2: Equivalent Single-Graph and Sharded Evidence
**Objective:** As an engine consumer, I want census evidence to have one meaning for single and sharded builds, so that completeness decisions do not depend on the build route.

#### Acceptance Criteria
1. When a build produces one graph, the OpenUltraSAST engine shall report the census values obtained for that graph and a shard count of one.
2. When a build produces multiple shards, the OpenUltraSAST engine shall report the summed file, method, and call counts; every unique graph file name exactly once in stable order; and the exact shard count.
3. When all shards report the same overlay set and maximum-heap value, the OpenUltraSAST engine shall retain those values in the aggregate census.
4. If any shard lacks a complete census, graph file names, or consistent required engine evidence, the OpenUltraSAST engine shall reject the aggregate census as incomplete.
5. When an E0 session receives a complete census whose shard count exceeds one, the E0 producer shall report the existing graph-incomplete outcome and shall not run row questions over a graph that cannot preserve cross-shard flows.

### Requirement 3: E0 Reuses the Build Census
**Objective:** As an E0 operator, I want the producer to consume census evidence already obtained during graph preparation, so that a second census-only graph import cannot exhaust the per-query ceiling before row analysis starts.

#### Acceptance Criteria
1. When a successful E0 graph build provides a complete census, the E0 producer shall derive its graph file list, source-byte proof, and shard status from that census before running row questions.
2. When a complete build census is available, the E0 producer shall not launch a standalone census query or reopen the graph solely to obtain census evidence.
3. When the complete census names the requested file in a single graph and the source-byte proof is nonzero, the E0 producer shall proceed to the existing row questions using that same graph build.
4. If the complete census does not name the requested file, the E0 producer shall report the existing source-file-absent-from-graph outcome and shall not run row questions for that file.
5. While the E0 producer uses a carried census, the OpenUltraSAST engine shall preserve the existing whole-repository graph, row-question set, and result semantics.

### Requirement 4: Failure Visibility and Cache Safety
**Objective:** As an E0 operator, I want census failures to remain explicit and non-reusable, so that failed or partial work cannot look clean on later runs.

#### Acceptance Criteria
1. If census production times out, fails, or returns no usable payload, the OpenUltraSAST engine shall expose an explicit engine failure and shall not produce a clean row result.
2. If a census-named source file cannot be resolved and read from the build input, the E0 producer shall report an input-evidence failure rather than omitting that file from the source-byte proof.
3. If the complete census reports no graph files or the resolved graph files total zero source bytes for nonempty input, the E0 producer shall report the existing no-source-bytes outcome and shall not run row questions.
4. If a single graph or shard contributes only partial census evidence, the OpenUltraSAST engine shall reject the whole census and shall not run dependent row questions.
5. When census evidence is rejected, the E0 producer shall mark every dependent row with the explicit failure reason and shall not store that result as a reusable success.
6. When a stored successful E0 result is considered for reuse, the E0 producer shall reuse it only while its code, context, analysis semantics, scope, and census-contract identity still match.

### Requirement 5: Regression and Governed Measurement
**Objective:** As the maintainer, I want fresh evidence that census reuse removes the measured startup blocker without changing analysis semantics, so that I can decide whether E0 is ready before authorizing E1.

#### Acceptance Criteria
1. When regression validation compares a carried census with an independently obtained reference census on representative single-graph and multi-shard fixtures, the validation shall show equivalent required census fields or report the mismatch as a failure.
2. When the frozen vulnerable Langflow E0 case is replayed in the shipped image, the measurement shall record nonzero input proof, graph and source byte counts, total startup time, engine invocation count, and whether the existing row questions started and answered.
3. When the Langflow build census succeeds, the E0 producer shall reach its existing row questions without a standalone census invocation under the unchanged 300-second query ceiling.
4. If the Langflow replay cannot produce complete census evidence or answer the row questions, the measurement shall report the failure and its phase rather than recording a clean result.
5. The OpenUltraSAST engine shall keep the default and configured query-ceiling behavior unchanged for this feature.
6. The engine-change-scoped-analysis workflow shall not start E1 or any model call as part of this feature.

