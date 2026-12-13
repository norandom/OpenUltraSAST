# Technical Design: Engine Change-Scoped Analysis

## Overview

The E0 producer currently reopens a completed Joern graph with `census.sc` before it asks the existing dominance and taint questions. On the frozen vulnerable Langflow case, that standalone import repeatedly consumes the unchanged 300-second query ceiling, so no row question starts. This design makes graph preparation emit a complete, typed census and carries that evidence on the exact `CpgResult` used for later questions.

The implementation extends the existing overlay preparation boundary rather than adding a second graph coordinator. `JoernBackend` remains the sole owner of build processes, graph replacement, source-path resolution, byte proof, sharding, and cleanup. A new pure module owns the immutable evidence types, fenced-payload validation, and census aggregation. E0 consumes the carried evidence without reopening the graph.

### Goals

- Bind complete census evidence to every accepted native nonempty build.
- Give single graphs and complete shard sets one typed evidence contract.
- Remove E0's standalone census invocation while preserving its graph and row-query semantics.
- Fail visibly on malformed, partial, unresolved, unreadable, or stale evidence.
- Record enough shipped-image evidence to judge the frozen Langflow replay before any E1 decision.

### Non-Goals

- Changing the 300-second query ceiling or the separate 900-second build ceiling.
- Adding a session-wide budget, query batching, streaming, or evidence-pass changes.
- Changing dominance, taint, whole-repository scope, or detection claims.
- Migrating durable `GraphArtifact` manifests.
- Starting E1, DSPy compilation, or any model call.

## Boundary Commitments

### This Specification Owns

- The immutable build-census/evidence contract and its contract version.
- Overlay-time production and backend validation of evidence for every supported native route.
- Additive transport of fresh evidence on `CpgResult`.
- E0's fail-closed consumption, row provenance, cache identity, record validation, and Markdown projection.
- Reference-census regression checks and the governed Langflow replay.

### Out of Boundary

- Joern query algorithms and their request parameters.
- Frontend source-selection policy, except choosing the already shipped Python direct route before its existing fallback.
- Durable graph artifact schema and reuse eligibility.
- General scan/push consumers that do not require fresh E0 evidence.
- E1/model work and any readiness or recall conclusion beyond the E0 measurement.

### Allowed Dependencies

- `cpg.backend` may depend on the pure `cpg.census` contract and existing `cpg.artifact` byte helpers.
- `hunt.annotations` may read `CpgResult.build_evidence` and census types, but may not own graph or source-evidence reconstruction.
- E0 driver modules may consume only produced row/session records; they do not call the backend or inspect graphs.
- The cache key may depend on the named census contract version in addition to existing code, context, scope, image, and query identities.
- Tests and the governed measurement may invoke `census.sc` as an independent reference; native E0 startup may not.

### Revalidation Triggers

Revalidate this design when any of these change:

- `overlay.sc` or `census.sc` field names, fences, count encoding, overlay encoding, or heap observation.
- A supported language changes frontend or parse/fallback routing.
- `_apply_overlays` graph-replacement behavior or its Boolean override contract changes.
- `CpgResult`, `GraphArtifact`, FeatureTable provenance, cache identity, or E0 record schema changes.
- Source-name normalization or the exact synthetic marker `<unknown>` changes.
- The frozen Langflow head, asked file, image digest, or benchmark row questions change.

## Architecture

### Selected Pattern

Use a hybrid contract boundary: immutable types and pure validation live in `cpg/census.py`; process and filesystem orchestration stay in `JoernBackend`. This avoids both a larger untyped backend payload and a second stateful graph coordinator.

```text
frontend / joern-parse
        |
        v
JoernBackend -- overlay.sc fenced payload --> BuildCensusContract
     |                    |                         |
     |                    +-- saved graph replaces raw graph
     +-- resolves/opens census sources
     +-- measures final graph
     v
CpgResult(build_evidence=BuildEvidence)
     |
     v
E0EvidenceGate --> existing dominance --> existing taint
     |                                      |
     +--> row provenance/cache ------------+
                         |
                         v
                   E0 record/report
```

### Technology Alignment

| Area | Choice | Reason |
|---|---|---|
| Runtime types | Frozen Python dataclasses and tuples | Matches existing Python contracts and prevents mutation after graph binding |
| Wire format | Existing fenced JSON on stdout | Reuses the backend's bounded subprocess boundary |
| Scala query | Existing Joern/ujson script environment | Adds no engine or package dependency |
| Identity | Named contract version plus existing byte digests | Makes semantic invalidation reviewable without weakening implementation invalidation |
| Persistence | Existing JSON/JSONL stores | No service, database, or durable graph-manifest migration |

## File Structure Plan

### New Files

- `src/openultrasast/cpg/census.py` — `BuildCensus`, `BuildInputProof`, `BuildEvidence`, `CensusContractError`, wire parsing, validation, and pure census aggregation.
- `tests/test_cpg_census.py` — contract, error, normalization, aggregation, and invariant tests.
- `benchmarks/measurements/2026-12-13-engine-census-carry/NOTES.md` — governed command, instrument proof, limitations, and result interpretation.
- `benchmarks/measurements/2026-12-13-engine-census-carry/record.json` — validated E0 record when the replay is run.
- `benchmarks/measurements/2026-12-13-engine-census-carry/run.log` — bounded shipped-image execution log.

### Modified Files

- `src/openultrasast/cpg/backend.py` — route preparation, path-bound overlay outcome, evidence construction, typed failure carrier, `CpgResult` transport, and graph identity.
- `src/openultrasast/cpg/queries/overlay.sc` — full versioned census payload after save.
- `src/openultrasast/hunt/annotations/engine_session.py` — carried-evidence gate, session evidence, and question counters; removes the E0 census call.
- `src/openultrasast/hunt/annotations/engine_row.py` — per-row evidence and question-count projection.
- `src/openultrasast/hunt/annotations/table.py` — current-version Joern columns with schema-v1 legacy-read compatibility.
- `src/openultrasast/hunt/annotations/cache.py` — versioned engine record validation and neutral current-run fields on cache hit.
- `src/openultrasast/hunt/annotations/cache_key.py` — census-contract identity.
- `src/openultrasast/hunt/annotations/shared.py` — Joern producer-version bump and bounded reason mapping.
- `benchmarks/driver/e0_change.py` — session aggregation and top-level census contract version.
- `benchmarks/driver/e0_compare.py` — current-contract field validation and legacy record reading.
- `benchmarks/driver/e0_markdown.py` — proof, graph, and question columns.
- Relevant backend, query-compile, annotation, cache, image, graph-reuse, and E0 driver tests.

### Existing Unchanged Dependencies

- `src/openultrasast/cpg/artifact.py` — `GraphArtifact` and byte helpers; the manifest schema remains unchanged and cannot synthesize current-worker evidence.
- `src/openultrasast/cpg/queries/census.sc` — independent reference/compatibility query, never an E0 production-startup step.
- `src/openultrasast/hunt/annotations/engine_edge.py` — process classification and timing remain unchanged; session-local counters bracket the two existing calls.

## Build Route Matrix

Every accepted native nonempty route reaches the same overlay/evidence preparation boundary.

| Declared language | Graph route | Evidence route | Fallback rule |
|---|---|---|---|
| Python | `pysrc2cpg` direct | `overlay.sc` save and payload | `joern-parse --language pythonsrc` only when direct produced no graph and no named refusal; never after overlay/evidence failure |
| JavaScript / TypeScript | `jssrc2cpg` direct | `overlay.sc` save and payload | Existing direct-route retry behavior only |
| PHP | `php2cpg` direct/retry; optional final shards | Every accepted graph or final shard runs `overlay.sc` | No `joern-parse` fallback; every shard must be complete |
| Java | `joern-parse --language javasrc` | Idempotent `overlay.sc` preparation after parse success | Existing direct fallback after parse failure, followed by the same preparation boundary |
| C / C++ | `joern-parse --language newc` | Idempotent `overlay.sc` preparation after parse success | Existing direct fallback after parse failure, followed by the same preparation boundary |

`overlay.sc` may observe overlays already present on a parse-built graph; it still saves the final graph and emits the same contract. A route never falls back because census or overlay evidence failed: that would hide the decisive failure behind another graph.

## System Flows

### Native Build and Evidence Flow

1. The public backend build clears `last_failure`, `last_evidence_failure`, and any pending path-bound overlay outcome. Deadline-scoped backend copies begin equally clear and copy both final failure carriers back to the caller.
2. The selected frontend or `joern-parse` writes a raw graph.
3. Before `_apply_overlays`, the backend clears pending evidence for the canonical target graph path.
4. `overlay.sc` imports the graph, applies any missing overlays, saves it, and prints exactly one fenced payload.
5. The backend parses the payload. Only after the saved graph atomically replaces the raw graph does it publish the parsed census for that canonical target path.
6. The build route consumes that outcome once for the same final path. A Boolean override that returns `True` without publishing state remains callable for compatibility, but yields no accepted native evidence and never triggers `census.sc`.
7. The backend normalizes every census file name against the exact build root. Exact `<unknown>` is retained in the census but excluded from source proof. Every other name must resolve inside the root and open successfully; streamed byte counts form `source_bytes`.
8. The backend chooses the lexicographically first normalized real source as `BuildInputProof`, records its repository-relative POSIX path and positive bytes, and measures the final installed graph into positive `graph_bytes`.
9. A single graph gets `shards=1`. For shards, pure census aggregation runs only after every shard is complete; the backend separately sums source and final-graph bytes and chooses the deterministic proof.
10. The immutable `BuildEvidence` is appended to the exact `CpgResult` whose query closures reference that graph.

### E0 Consumption and Question Flow

1. `_build_session` obtains `CpgResult` and reads `build_evidence`; it never calls `result.run("census", {})`.
2. It requires the current contract version, complete file names, positive input/source/graph bytes, and one shard. More than one shard retains the existing `graph_incomplete` outcome.
3. It tests requested-file membership against the already normalized carried names. It does not resolve, open, or recount sources.
4. Before each dominance or taint `result.run`, the session increments `questions_started`. After a successful meter outcome and accepted non-`None` response, it increments `questions_answered`.
5. `engine_row` snapshots the counter deltas and projects the immutable build evidence and row question counts beside existing results.
6. The cache stores original-run evidence. A cache-hit row reports neutral current-run proof/query fields so it cannot claim a fresh engine invocation.

### Failure Flow

1. Process timeout, OOM, kill, undecodable output, and nonzero exit remain decisive in `_EngineMeter`; a later contract symptom cannot replace their status or cause.
2. Exit-zero payload, graph-replacement, source-resolution, or aggregation rejection is carried as `JoernBackend.last_evidence_failure: CensusContractError | None`.
3. The public `build` clears this field at its start, copies it through `dataclasses.replace` deadline-scoped instances, and copies the final value back with `last_failure`.
4. `source_path_escape` and `source_unreadable` map to the existing `source_unreadable` E0 reason with bounded detail. `missing_fence`, `malformed_payload`, `missing_field`, `invalid_value`, `version_mismatch`, `saved_graph_missing`, and `partial_shard` map to `engine_failure: census_contract_<code>`.
5. A complete census with no files or zero real source bytes maps to existing `no_source_bytes`; multiple shards map to existing `graph_incomplete`; an absent asked path maps to existing `source_file_absent_from_graph`.
6. Rejected evidence disposes the graph, marks dependent rows failed, and is never stored as a reusable success.

## Requirements Traceability

| Requirement | Design coverage |
|---|---|
| 1.1 | `BuildCensus` schema, overlay wire contract, and route matrix |
| 1.2 | Path-bound overlay outcome and additive `CpgResult.build_evidence` |
| 1.3 | Backend-owned `BuildInputProof` and streamed source opening |
| 1.4 | Strict parser, typed failures, and fail-closed build flow |
| 2.1 | Single-graph finalization sets `shards=1` |
| 2.2 | Pure count aggregation, stable unique names, exact shard count |
| 2.3 | Aggregate equality checks for overlays, heap, and version |
| 2.4 | Complete-shard gate and `partial_shard` failure |
| 2.5 | E0 evidence gate preserves `graph_incomplete` before questions |
| 3.1 | `_EngineSession` consumes files, bytes, and shard state from `BuildEvidence` |
| 3.2 | E0 flow removes `result.run("census", {})` |
| 3.3 | Membership/positive-proof gate then existing questions on the same result |
| 3.4 | Carried normalized names and existing absent-file outcome |
| 3.5 | Unchanged whole-repository build scope and dominance/taint requests |
| 4.1 | Decisive process outcomes plus typed exit-zero contract failures |
| 4.2 | Backend-only resolution and `source_unreadable` projection |
| 4.3 | File/source-byte invariants and `no_source_bytes` |
| 4.4 | Per-graph and per-shard completeness gate |
| 4.5 | Failure disposal, row projection, and no-success-store rule |
| 4.6 | Contract version in cache identity and producer-version bump |
| 5.1 | Carried-versus-reference census regression tests |
| 5.2 | E0 proof/graph/question fields and shipped-image measurement record |
| 5.3 | Route preparation and process-count assertion: no standalone census |
| 5.4 | Phase-bearing typed failures and failed measurement rules |
| 5.5 | Unchanged query-ceiling configuration and tests |
| 5.6 | Explicit non-goal and validation guard: no E1/model command |

## Components and Interfaces

### BuildCensusContract

**Location:** `src/openultrasast/cpg/census.py`

```python
CENSUS_CONTRACT_VERSION = "1"

@dataclass(frozen=True)
class BuildCensus:
    files: int
    methods: int
    calls: int
    file_names: tuple[str, ...]
    overlays: tuple[str, ...]
    max_heap_mb: int
    shards: int = 1

@dataclass(frozen=True)
class BuildInputProof:
    path: str
    bytes_read: int

@dataclass(frozen=True)
class BuildEvidence:
    census: BuildCensus
    input: BuildInputProof
    source_bytes: int
    graph_bytes: int
    contract_version: str

@dataclass(frozen=True)
class CensusContractError(Exception):
    code: str
    detail: str
```

`detail` is limited to 200 characters, removes scratch-root prefixes, and is never used as identity. The allowed codes are `missing_fence`, `malformed_payload`, `missing_field`, `invalid_value`, `version_mismatch`, `source_path_escape`, `source_unreadable`, `saved_graph_missing`, and `partial_shard`.

`overlay.sc` emits exactly one JSON object between `---OUSAST-CPG-BEGIN---` and `---OUSAST-CPG-END---`:

```json
{
  "contract_version": "1",
  "files": "3",
  "methods": "12",
  "calls": "31",
  "file_names": ["src/a.py", "src/b.py", "<unknown>"],
  "overlays": "base,controlflow,typerel,callgraph,ossdataflow",
  "maxHeapMB": "4096"
}
```

Version, counts, and heap are nonnegative decimal strings; `maxHeapMB` is positive; names are strings; overlays split into a stable tuple. `contract_version` must equal `CENSUS_CONTRACT_VERSION`. `parse_build_census` returns a value or raises the typed bounded error. `aggregate_build_censuses` sums files/methods/calls, stable-deduplicates names, sets exact shard count, and requires identical overlays, heap, and version. It never aggregates graph or source bytes.

### JoernBuildEvidenceProducer

**Location:** `src/openultrasast/cpg/backend.py`, `queries/overlay.sc`

- Retains ownership of process launch, deadlines, graph paths, replacement, source opens, shard lifecycle, and cleanup.
- Appends `build_evidence: BuildEvidence | None = None` to `CpgResult`; existing positional construction remains valid.
- Maintains a private path-bound pending overlay census cleared before use, published only after replacement, and consumed once.
- Maintains `last_evidence_failure`, cleared and propagated alongside `last_failure` across deadline-scoped copies.
- Requires exact `<unknown>` handling; rejects every other escaping, unresolved, or unreadable name.
- Uses binary streaming to count real source bytes and final graph bytes without loading whole repositories into memory.
- Makes `describe_graph` consume fresh carried evidence; `load_graph` and unchanged `GraphArtifact` never invent it.

### E0EvidenceGate

**Location:** `engine_session.py`, `engine_row.py`

- Accepts only current, positive, single-graph evidence for E0 row questions.
- Stores normalized graph names, proof path/bytes, source bytes, graph bytes, and contract version in `_EngineSession`.
- Keeps cumulative `questions_started` and `questions_answered` counters around the existing two query calls.
- Projects per-row deltas without changing dominance/taint payloads or the process meter.
- Disposes and fails on missing/partial evidence; does not perform a compatibility census.

### InstrumentCacheProjection

**Location:** `table.py`, `cache.py`, `cache_key.py`, `shared.py`

New Joern provenance fields are:

| Field | Type | Fresh-row meaning | Cache-hit meaning |
|---|---|---|---|
| `input_proof_path` | `str | None` | Repository-relative source opened for proof | `None` |
| `input_proof_bytes` | `int` | Positive bytes opened at that path | `0` |
| `graph_bytes` | `int` | Positive final graph bytes | `0` |
| `questions_started` | `int` | Row query invocations begun | `0` |
| `questions_answered` | `int` | Begun invocations with accepted responses | `0` |

For fresh rows, counts are nonnegative and answered never exceeds started. The cache engine record stores all original-run fields and validates positive build proof/graph bytes. Cache-hit projection is deliberately neutral because no current engine process ran. `CENSUS_CONTRACT_VERSION` participates in key parts and record validation; `JOERN_VERSION` is bumped.

FeatureTable remains schema version 1. The five fields are added to the allowed Joern column set, but the validator distinguishes legacy from current producer rows:

- A row with the new `JOERN_VERSION` must contain all five fields with valid types and invariants.
- A row with an older producer version may omit all five and remains readable.
- If a legacy row contains any of the five, it must contain and validate all five; partial optional state is rejected.
- Writers always emit the complete current set.

This is a compatibility reader, not a persisted-data migration. Existing schema-v1 JSONL remains readable; current incomplete rows fail loudly.

### E0MeasurementProjection

**Location:** `e0_change.py`, `e0_compare.py`, `e0_markdown.py`

Each session records one deterministic `input_proof_path`, maximum repeated proof/source/graph bytes, summed row question counts, existing startup/query seconds and statuses, and existing causes. A new top-level `census_contract_version` identifies new records.

The comparator continues to load legacy records without the top-level version. When the version is present, it must equal the supported version and every session must contain and validate the new fields. One new-version record and one legacy record are not comparable. Markdown renders input proof, source bytes, graph bytes, questions started/answered, startup time, and causes.

## Data Invariants

- `BuildCensus.files`, `methods`, and `calls` are nonnegative; `max_heap_mb` and `shards` are positive.
- `BuildEvidence.contract_version == CENSUS_CONTRACT_VERSION`.
- Accepted native nonempty evidence has at least one real name, positive input/source/graph bytes, and an input path among its normalized real names.
- Exact `<unknown>` is the only non-source marker; variants are treated as real names and rejected if unresolved.
- Resolved real sources remain beneath the resolved build root, including through symlinks.
- Aggregate evidence exists only when every shard is complete and its overlay, heap, and version fields agree.
- `0 <= questions_answered <= questions_started` for every row and session.
- Fresh E0 success requires one shard and asked-file membership; multi-shard observability never implies cross-shard query safety.

## Error Handling

| Condition | Carrier | E0 outcome | Reusable success |
|---|---|---|---|
| Timeout/OOM/kill/nonzero process | Existing meter outcome/status | Existing process-specific reason | No |
| Exit-zero malformed or incomplete payload | `last_evidence_failure` typed code | `engine_failure: census_contract_<code>` | No |
| Escaping/unreadable census source | `last_evidence_failure` typed code | `source_unreadable` with bounded detail | No |
| Missing saved replacement graph | `saved_graph_missing` | `engine_failure` | No |
| No graph files or zero source bytes | Evidence invariant | `no_source_bytes` | No |
| More than one shard in E0 | Valid census shard count | `graph_incomplete` | No |
| Asked file absent | Valid normalized names | `source_file_absent_from_graph` | Existing failure policy only |
| Contract/cache identity mismatch | Key/record validation | Cache miss and fresh computation | Not reused |

## Testing Strategy

### Unit Tests

- Parse exact wire fields, fences, decimal types, version, names, overlays, and bounded errors.
- Aggregate single/multiple censuses; reject missing, inconsistent, or partial shards.
- Resolve relative/absolute names, symlink escapes, unreadable files, exact `<unknown>`, and deterministic proof selection.
- Preserve existing positional `CpgResult` construction and `dataclasses.replace` behavior.
- Validate schema-v1 legacy FeatureTable reads, reject incomplete current-version rows, and accept complete current rows.
- Validate cache record/store/hit fields, contract mismatch misses, and neutral hit projection.

### Backend Integration Tests

- Exercise Python primary and fallback, JavaScript/TypeScript direct, PHP single and sharded, Java, C, and C++ routes.
- Assert pending overlay state is cleared, path-bound, published after replacement, and consumed once.
- Assert a Boolean-only `_apply_overlays` override never launches `census.sc` and cannot satisfy E0 evidence.
- Compare carried fields with `census.sc` reference results on representative single and multi-shard fixtures.
- Prove the instrument opens a known nonempty included source and records its exact size before accepting measurement.

### E0 and Image Tests

- Assert E0 never calls the `census` query and reaches unchanged dominance/taint requests with carried evidence.
- Cover missing evidence, malformed payload, source unreadable, no bytes, absent asked file, and multi-shard refusal.
- Validate new/legacy E0 records, Markdown columns, process counts, cache rerun behavior, and unchanged query ceiling.
- In the shipped image, preflight-open frozen Langflow `src/backend/base/langflow/helpers/flow.py` at head `f4a2179bfddf8581ff1b1c671bafbffd8d2886e4` and require exactly 17,624 bytes before trusting the replay.
- The governed replay passes only with positive input/source/graph bytes, no standalone census process, positive started and answered question counts, and an explicit result or explicit failure phase.
- No validation command invokes E1 or a model.

## Security and Safety

- Resolve with `strict=True`, verify the resolved path remains below the resolved build root, then open it in binary mode; symlink escapes fail.
- Stream bytes in bounded chunks and keep only counts, normalized relative names, and one proof path.
- Remove scratch-root prefixes and cap failure detail at 200 characters before row/cache/report projection.
- Never interpret an exit-zero empty/malformed payload or a zero-byte proof as a clean graph.
- Keep process timeout/OOM evidence decisive so a secondary parser error cannot mask the actual resource failure.

## Performance and Operational Constraints

- Direct routes reuse the overlay JVM already required to save analysis overlays; they add payload computation, not a second graph import.
- Parse-success routes add one idempotent preparation invocation so they can emit the same bound evidence. Build ceilings remain unchanged and tests record the cost.
- E0 removes its census-only graph reopen, keeps the query ceiling unchanged, and keeps dominance/taint invocation count unchanged.
- Source proof is one pass over named files using streaming reads; no source content is retained.
- A performance regression is explicit if the Langflow replay starts a standalone census, never reaches questions, or reports implausibly fast/zero instrument values.

## Migration and Rollout

1. Add pure types/tests and versioned overlay payload.
2. Add path-bound backend evidence and all native routes; keep `CpgResult` additive with a default.
3. Switch E0 to fail-closed carried evidence and add current row/cache fields.
4. Bump `JOERN_VERSION` and add `CENSUS_CONTRACT_VERSION` to graph/cache identities, forcing intentional misses.
5. Keep FeatureTable schema v1 with the explicit legacy-reader policy; do not rewrite stored JSONL.
6. Keep `GraphArtifact` unchanged; loaded artifacts expose no fresh evidence.
7. Run unit/integration/image validation, then the governed Langflow replay.
8. Update the spec evidence and ask separately before any E1 work.

Rollback is code-only: remove the new consumer path and restore the old producer version. New cache identities do not overwrite old identities, and durable graph artifacts were not migrated.

## Parallel Implementation Boundaries

After contract tests establish the types and wire schema, work can fan out into bounded branches:

- Backend route/evidence production and its integration tests.
- E0 session/row consumption and failure projection.
- FeatureTable/cache identity and compatibility tests.
- E0 record/comparator/Markdown projection.

The branches reconverge before shipped-image validation. The overlay schema and `BuildEvidence` interface are the shared dependency; the governed replay is sequential and last.
