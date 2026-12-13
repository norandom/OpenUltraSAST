# Research & Design Decisions

## Summary
- **Feature**: `engine-change-scoped-analysis`
- **Discovery Scope**: Extension with a cross-component runtime contract
- **Key Findings**:
  - The full census schema already exists in `census.sc`, but successful build routes discard or never produce it; E0 therefore opens the graph again.
  - Langflow uses the Python parse-success route, so retaining only the existing PHP census cannot remove the measured blocker.
  - An additive, immutable build-evidence field on `CpgResult` preserves existing constructors while allowing production builds and E0 to adopt a strict contract.

## Implementation Gap Analysis

### Current State

The engine has three relevant graph paths:

1. JavaScript and TypeScript run a direct frontend and then `overlay.sc`. The graph is already open during overlay preparation, but that script emits only file and method counts and `_apply_overlays` reduces the payload to a Boolean.
2. PHP runs a retrying direct frontend. Clean and warning-recovered graphs run `census.sc` for completeness, but `_graph_census` reduces the payload to two integers. Final remainder and island shards are not aggregated until a later query.
3. Python, Java, and C parse-success builds return after `joern-parse` with no carried census. E0's later `result.run("census", {})` is their only full census.

`CpgResult` is the de facto backend contract and has many positional construction sites. `engine_session._build_session` consumes the result, launches the redundant census, derives graph files and source bytes, then permits row questions. Cache cleanliness and failure status depend on the ordered meter outcomes and `startup_outcomes` boundary.

### Requirement-to-Asset Map

| Requirements | Existing Assets | Gap | Classification |
|---|---|---|---|
| 1.1–1.4 | `census.sc`, `overlay.sc`, `_check_instrument`, `CpgResult` | No typed complete build evidence; overlay and parse-success paths lose fields; input probe records no byte count | Missing |
| 2.1–2.5 | `_aggregate_censuses`, `query_across`, PHP sharding | Aggregation omits inconsistent fields instead of rejecting; final shards have no build-bound evidence | Missing |
| 3.1–3.5 | `_build_session`, `_graph_files`, `_graph_shards` | E0 owns a standalone census launch; no carried evidence on Python parse success | Missing |
| 4.1–4.6 | `_failure_reason`, `_EngineMeter`, cache clean-work gate, cache-key digests | Source-byte accounting silently skips unreadable real paths; census contract has no explicit identity | Missing |
| 5.1–5.6 | real query compile tests, shipped-image producer tests, E0 records and reports | No carried-versus-reference parity test; no graph-byte field; Langflow has not passed the new route | Missing |
| All | Whole-repository CPG and raw-graph refusal | Shards cannot preserve cross-shard flows and must remain rejected by E0 | Constraint |

### Compatibility and Integration Constraints

- Append new `CpgResult` fields with defaults; do not reorder its existing fields.
- Preserve `_apply_overlays(...) -> bool` because tests and benchmark subclasses override or compare that contract exactly.
- Keep process launch, graph lifecycle, scratch cleanup, sharding, and failure classification in `JoernBackend`.
- Keep runtime heap evidence out of durable `GraphArtifact`; an old artifact cannot truthfully describe a current worker's heap.
- Preserve meter ordering: build, overlay, and census preparation are startup work; dominance and taint remain query work.
- Synthetic graph names such as `<unknown>` remain census evidence but are not repository source paths. Every real named source must resolve and be opened successfully.
- Keep the default and configured query ceiling unchanged. Build preparation remains under the existing build ceiling.

### Implementation Options

| Option | Description | Strengths | Risks / Limitations |
|---|---|---|---|
| A. Extend `backend.py` only | Add raw or typed evidence, parsing, aggregation, and path-bound state directly to the existing backend | Few files; minimal import changes | Adds another responsibility to a 2,020-line module; weak separation and higher stale-state risk |
| B. New census coordinator | A new stateful component owns process callbacks, evidence lifecycle, parsing, and aggregation | Strong isolation | Duplicates orchestration already owned by the backend and adds a callback layer disproportionate to this slice |
| C. Hybrid pure contract | A new small module owns immutable types and pure validation/aggregation; the backend retains orchestration and carries evidence on `CpgResult` | Strong typing, bounded responsibility, compatible extension, isolated tests | Requires explicit identity hashing and careful handoff across every build route |

All three are feasible. Option C best fits the current code standards and avoids both untyped evidence and a second orchestration owner.

### Complexity and Risk

- **Effort**: M, three to seven implementation days. The logic is bounded, but route, failure, cache, image, and measurement tests are extensive.
- **Risk**: Medium. No new dependency is introduced, but build-route changes can alter graph completeness, startup wall time, cache reuse, and failure classification.
- **Research carried into design**: choose the integrated Python preparation route; define graph and input byte evidence; define explicit cache and graph identity; keep loaded durable artifacts outside the fresh-build evidence contract.

## Research Log

### Build and Overlay Census Production
- **Context**: Requirement 3 removes E0's standalone census without weakening graph evidence.
- **Sources Consulted**: `cpg/backend.py`, `queries/overlay.sc`, `queries/census.sc`, backend and real-query tests.
- **Findings**:
  - `overlay.sc` already owns import, overlay application, save, and a fenced payload, so direct-frontend builds can emit the full census without another graph open.
  - A successful `joern-parse` build never reaches that boundary. Python must use a direct-frontend-plus-overlay preparation route for the measured case; parse fallback must still pass through overlay preparation and emit the same contract.
  - Moving `census.sc` later inside `build()` would change ownership but retain the measured standalone import, so it is not the selected path.
- **Implications**: Build preparation becomes the only production point for fresh build evidence. E0 is a strict consumer and has no census fallback.

### Shard Evidence and Whole-Repository Semantics
- **Context**: Requirements 2.2–2.5 require aggregate evidence but prohibit treating split graphs as whole-repository flow evidence.
- **Sources Consulted**: `_build_sharded`, `_split_into_shards`, `query_across`, `_aggregate_censuses`, E0 shard-failure tests.
- **Findings**:
  - Counts can be summed and names de-duplicated, but overlay and heap evidence are valid only when identical across every shard.
  - A missing or malformed shard census must fail the result, not be omitted.
  - E0 must continue to reject `shards > 1` before row questions because aggregation cannot recover cross-shard flows.
- **Implications**: Aggregation proves what was built; it does not upgrade the graph's analysis semantics.

### Result, Cache, and Artifact Compatibility
- **Context**: Requirements 4.5–4.6 require failed work to remain non-reusable and successful work to match its census contract.
- **Sources Consulted**: `CpgResult`, annotation cache/key modules, `GraphArtifact`, push reuse, model prefetched results.
- **Findings**:
  - A trailing optional field preserves positional construction sites; native production builds can require it while test doubles, prefetched results, and loaded artifacts may leave it absent.
  - E0 cache keys already include backend and startup-script digests, but a new pure census module needs an explicit contract version or digest.
  - `dataclasses.replace` in push reuse retains additive fields. Durable graph artifacts have counts and source paths but no current-worker heap evidence and must not synthesize it.
- **Implications**: Fresh-build evidence remains runtime-only. Graph artifact format stays unchanged; E0's producer version and cache identity change.

### Measurement Contract
- **Context**: Requirement 5 requires a governed shipped-image reading before E1 can be reconsidered.
- **Sources Consulted**: final E0 records, `e0_change.py`, E0 comparator/report modules, image producer tests.
- **Findings**:
  - Existing E0 records already carry total startup time, source bytes, process counts, status, causes, and whether questions answered.
  - They do not carry graph bytes, so the session instrument needs an additive graph-byte field and comparator validation.
  - The exact frozen Langflow head is `f4a2179bfddf8581ff1b1c671bafbffd8d2886e4`; the asked file is 17,624 bytes at line 399.
- **Implications**: The replay must prove a nonzero exact input read, a nonzero returned graph, complete carried evidence, no E0 census launch, and dominance/taint start and answer. Failure remains a failed measurement.

## Architecture Pattern Evaluation

| Option | Description | Strengths | Risks / Limitations | Notes |
|---|---|---|---|---|
| Backend-only extension | Put contract and orchestration together | Small initial diff | Enlarges an existing hotspot | Rejected during synthesis |
| Stateful coordinator | Delegate census lifecycle to a new service | Clear nominal ownership | Creates a second process/graph orchestrator | Rejected during synthesis |
| Hybrid contract boundary | Pure evidence types and validation; existing backend orchestration | Smallest cohesive design; independently testable | Requires explicit cross-route handoff | Selected for design |

## Design Decisions

### Decision: Use a Pure Runtime Evidence Contract with Existing Backend Orchestration
- **Context**: The census is shared evidence, but graph process ownership already belongs to `JoernBackend`.
- **Alternatives Considered**:
  1. Put types, parsing, aggregation, and lifecycle state in `backend.py`.
  2. Create a stateful census coordinator with process callbacks.
  3. Create a small pure contract module and leave process orchestration in the backend.
- **Selected Approach**: Add immutable `BuildCensus`, `BuildInputProof`, and `BuildEvidence` values plus pure parsing and aggregation in `cpg/census.py`. Append optional `build_evidence` to `CpgResult`; native nonempty builds require it.
- **Rationale**: This is the smallest design that is strongly typed without enlarging the backend's responsibilities or creating a second graph orchestrator.
- **Trade-offs**: One new module and explicit identity hashing are required. Test doubles and loaded artifacts may leave evidence absent, while E0 fails closed on absence.
- **Follow-up**: Verify every production build route and positional constructor before implementation completion.

### Decision: Produce the Census During Graph Preparation
- **Context**: A census moved unchanged into `build()` would retain Langflow's standalone graph import.
- **Alternatives Considered**:
  1. Run `census.sc` after every successful build under the build ceiling.
  2. Make Python use its existing direct frontend followed by overlay preparation; make parse fallbacks also pass through the overlay preparation boundary.
- **Selected Approach**: Extend `overlay.sc` to emit the full schema while the graph is open. Python uses direct `pysrc2cpg` plus overlay preparation as its primary path; any parse-success fallback passes through the same preparation boundary. Other direct routes reuse their overlay payload. `census.sc` remains the independent reference and compatibility query, not E0's production startup step.
- **Rationale**: This removes the measured census-only load instead of reclassifying it, while reusing frontends and overlay machinery already shipped.
- **Trade-offs**: Python's normal route changes from `joern-parse` to the same direct frontend already used as fallback. Image parity and graph completeness therefore become release gates.
- **Follow-up**: Compare full carried and reference censuses on Python, JavaScript/TypeScript, PHP, and shard fixtures.

### Decision: Carry Build Bytes but Keep Durable Artifacts Unchanged
- **Context**: The governed replay needs graph and source byte counts, while `GraphArtifact` cannot represent a current worker's heap.
- **Alternatives Considered**:
  1. Extend and migrate `GraphArtifact`.
  2. Carry fresh-build-only evidence on `CpgResult`.
- **Selected Approach**: `BuildEvidence` carries the full census, an exact input-open proof, aggregate source bytes, aggregate final graph bytes, and a contract version. Durable artifacts keep their existing count-only schema; loaded leases expose no fresh build evidence.
- **Rationale**: Runtime observations stay bound to the process and graph that produced them, with no false reconstruction from old manifests.
- **Trade-offs**: Consumers that require fresh evidence must reject a loaded or synthetic result without it. Standard scan and push reuse may continue using such results where their contracts do not require E0 evidence.
- **Follow-up**: Prove `describe_graph` consumes fresh carried evidence without another census and `load_graph` invents none.

### Decision: Version the Census Contract Explicitly
- **Context**: Cache reuse must change when census validation or row instrument semantics change.
- **Alternatives Considered**:
  1. Rely only on incidental backend and script byte digests.
  2. Add a named contract version and retain byte digests.
- **Selected Approach**: Add `CENSUS_CONTRACT_VERSION`, include it in graph and E0 cache identities, and bump the Joern producer version because unreadable-name handling and row provenance change.
- **Rationale**: Reviewers can see the semantic identity directly, while byte digests continue to invalidate implementation changes.
- **Trade-offs**: Existing stored annotations and eligibility identities become intentionally stale and require fresh evidence.
- **Follow-up**: Validate cache miss, store, hit, and graph-identity tests.

### Decision: Carry Evidence Failures Separately from Process Failures
- **Context**: Exit-zero contract rejection needs typed projection, while timeout, OOM, kill and nonzero exits already have decisive process evidence.
- **Alternatives Considered**:
  1. Encode every failure only in `last_failure` text.
  2. Replace the process meter's taxonomy with census-specific failures.
  3. Add a typed evidence-failure carrier beside the existing process carrier.
- **Selected Approach**: Add `last_evidence_failure: CensusContractError | None`, clear it at build start, propagate it through deadline-scoped backend copies, and consult it only when no decisive process failure exists. Source-path codes map to `source_unreadable`; other exit-zero contract codes map to bounded `engine_failure` details.
- **Rationale**: The producer can distinguish unread input from incomplete evidence without allowing a secondary parse symptom to hide the real process outcome.
- **Trade-offs**: Backend copies must propagate two failure fields, and tests must assert precedence.
- **Follow-up**: Cover timeout/OOM plus malformed-output combinations and exit-zero source-path rejection.

### Decision: Keep FeatureTable Schema v1 with Version-Aware Optional Fields
- **Context**: Five new Joern instrument fields are mandatory for current rows, but existing schema-v1 JSONL must remain readable.
- **Alternatives Considered**:
  1. Bump to schema v2 and regenerate all persisted tables.
  2. Make the fields optional for every row.
  3. Keep v1, allow absence only on older producer-version rows, and require the complete set on current rows.
- **Selected Approach**: Keep schema v1. Add the fields to the allowed set; require all five and their invariants when the row carries the new `JOERN_VERSION`; permit all five to be absent on older versions; reject partial optional state.
- **Rationale**: Old evidence remains inspectable while current writers cannot silently omit the new instrument.
- **Trade-offs**: Validation becomes producer-version-aware instead of being a single static column tuple.
- **Follow-up**: Add legacy-read, current-complete, current-missing, and legacy-partial fixtures.

## Risks & Mitigations
- **Python route changes graph shape** — compare carried and independent censuses, asked-file membership, and existing image answers before accepting the route.
- **A stale overlay payload binds to replacement graph bytes** — key transient outcomes by exact path, clear them before a new target, and consume only after the saved graph replaces the raw graph.
- **Shard evidence looks complete while flows are incomplete** — aggregate for observability but preserve E0's unconditional multi-shard refusal.
- **Synthetic names trigger false unreadable failures** — retain them in census evidence, exclude only recognized synthetic markers from repository source resolution, and reject every unresolved real name.
- **New startup work increases standard-scan time** — reuse overlay-time evidence on direct routes, record process counts and startup time, and fail the performance validation if an avoidable census process appears.
- **Old cache rows hide changed semantics** — explicit census-contract identity, code/script digests, and producer-version bump force a miss.
- **Shipped-image replay produces a plausible zero** — preflight opens the exact 17,624-byte Langflow object; success also requires nonzero graph/source bytes and row questions to start and answer.

## References
- `.kiro/specs/engine-change-scoped-analysis/requirements.md` — approved behavior and scope.
- `.kiro/specs/engine-change-scoped-analysis/brief.md` — measured history and selected direction.
- `.kiro/steering/roadmap.md` — engine work before E1.
- `src/openultrasast/cpg/backend.py` — current graph lifecycle and result contract.
- `src/openultrasast/cpg/queries/overlay.sc` and `census.sc` — current payload producers.
- `src/openultrasast/hunt/annotations/engine_session.py` — current E0 consumer and redundant census.
- `benchmarks/measurements/2026-12-12-dspy-driver-e0/` — governed final-pair evidence.
