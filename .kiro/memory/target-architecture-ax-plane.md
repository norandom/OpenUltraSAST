---
name: target-architecture-ax-plane
description: "Maintainer's target (2026-09-29) -- remove HarnessX, shift fully to google/ax once the plane increment proves value; token saving is a routing concern handled by the plane's small components"
metadata:
  node_type: memory
  type: project
  originSessionId: c09e30b2-39a4-4564-bc31-6ea71ffaa198
  modified: 2026-09-29T15:34:23.325Z
---

Maintainer, 2026-09-29: "goal is to remove harnessx and to shift to ax fully once we establish we have value.
the token saving strategy is a routing concern. ax can handle that and structure our services in small
components. this way we remove the spaghetti design and get to an actual multi agent system."

**What it means:**
- HarnessX (the `[harnessx]` extra, `HxScanOrchestrator`, the evolve loop, the anthropic-provider path) is to
  be removed, AFTER the ai-service-plane first increment (repo-facts + verify on the 46-candidate set) shows
  value (spec `.kiro/specs/ai-service-plane/`, task 8 measurement gates it).
- Routing = which Model/agent serves which concern, declared per Task in manifests, with a budget per task.
  Not prompt tricks inside one conversation.
- End state: ax (Task/Workspace/Model, reconciler, runner contract) as THE plane; our `Run` kind carries the
  DAG/artifacts/budgets until ax has them.

**Update 2026-09-29 (later):** maintainer: "would like to switch to ax completly now" -> chosen shape "ax
executes everything": kind cluster + Agent Substrate (gVisor; `hack/create-kind-cluster.sh`,
`hack/install-ate-kind.sh --deploy-ate-system`) + ax controller (deployed with `ko`) on the 7 GB host; the
reconciler submits Tasks through the `ax` CLI and is never a local subprocess executor; the runner posts its
output dir to the reconciler's artifact receiver (ax has no artifact channel); token attribution table from
provider usage per task and Model (`ousast plane status`). ax facts verified from the repos: Model providers
google|anthropic only (DeepSeek stays an annotated extension), token budgets on ax's roadmap, no dependsOn.
Tools go to ~/go/bin (kind, ax, ko) and ~/.local/bin (kubectl); ax needs Go 1.27 (GOTOOLCHAIN=auto).
Spec amended and committed as 6884bc8 (task 0 bring-up, R3.5/3.6 doctor, R4.4 delivery, R7 routing).

**Live ax on this host (2026-09-29, verified):** `ops/ax/up.sh` (idempotent; the substrate helper DELETES an existing
cluster, so steps are skipped when done). Gotchas, each cost a failed run: Substrate installs no WorkerPool
("no free workers") -> `ops/ax/workerpool.yaml.tmpl`; actor images must be digest-pinned (tags rejected) and
ax's default runner image on gcr.io needs credentials -> our `localhost:5001/ousast-runner@sha256:...` (pin in
`~/.cache/ousast/ax-src/runner-image`); a release `ax` CLI skews from the server -> build it from the deployed
checkout; ax API rejects unknown fields (protojson) and metadata is `name`+`atespace` only, GitRepo has no
`commit` -> pins/bindings are stripped `openultrasast.io/*` annotations carried by env; `ax apply` leaves a Task
Suspended until `ax resume` (first resume may DeadlineExceeded while the golden snapshot builds); ax has NO
Completed phase -> completion = our artifact delivery; the runner must stay up as PID 1 after the command exits.
Disk: the host hit 100% during bring-up (kind node volume ~4 GB); `go clean -cache` freed 3.8 GB.

**Later the same day (verified live):** Substrate boots each new template once as a GOLDEN actor (atespace
`ate-golden`) with the same image+env, so the runner only runs its command after a start request sent through
`atenet-router` with `ate-target-actor: <atespace>/<task>` (the golden actor is never addressed); the DeepSeek key
travels only in that request (spec R4.5/4.6). Actor egress goes through the `atenet-egress` gateway, deny by
default, per-actor EgressPolicy (`kubectl ate create egress-policy`), hostnames only (no IPs), https rules are
MITM (need the gateway CA) so use tls_passthrough; the Envoy gateway needs a Rust build, so the agentgateway
variant was applied by rendering its kustomization (no build). ax hands AX_TASK_YAML with server fields
(creationTimestamp, status); a Task applied before its Workspace gets no workspaces. Disk filled twice more
(Substrate reinstall, ko); user OK'd clearing the Go module cache; old openultrasast images/build cache NOT cleared.

**Increment measured on ax (2026-09-29, benchmarks/independent/plane-increment-1.json, commit c5e6ed3):**
validation-46 ran done (60 tasks, 357 calls, $0.83 incl. recorded triage). Cost $0.0194/candidate vs $0.022:
met. Declared sites agreed 14/20 vs reference 16/20: NOT MET. Plane passes flag 17/20 in either pass vs reference 19/20 (NOT 19: agree's declared_sites_matched is candidate coverage, not detection -- corrected 09-30); two-pass
agreement flicker (budibase, froxlor lost; unleash gained). Per the spec, design revisit before task 9 and
before the harnessx-removal spec starts. One-case check Run: plane/runs/check-lmdeploy.yaml.

**Gate met after tie-break (2026-09-30, plane-increment-2.json, commit 67699e8):** third verify pass on the 10
a/b-disputed candidates, 2-of-3 (Req 6.4): 16/20 agreed (= reference), $0.0205/candidate incl. recorded triage
(reference $0.022). Caveats: same-set design change (not a qualification); 17 vs 19 sites flagged in any pass;
agreed candidates 23 -> 28 (three non-declared pgadmin). Next per spec: task 9 handover; harnessx-removal spec
may now start (its gate = increment met).

**Maintainer, 2026-09-30:** "Please remove harnessx completely. the memory layer that saves tokens takes over the
evolutionary improvements as well as loop engineering." -> harnessx-removal spec amended: no optional path left;
plane memory (repo facts, verdicts, disputes, costs, keyed by repo+pin) feeds evolve's proposals and the
run-measure-propose-gate loop as a plane Run (Req 6).

**Maintainer, 2026-09-30: "later i will deploy this in a separate kube env."** Keep new plane work portable: no new
host-only assumptions (host receiver, localhost:5001, kind-* context, host paths). Current gaps are tabled in
ops/ax/README.md "Moving to a separate Kubernetes cluster"; note ax's deploy sets AX_SNAPSHOTS_BUCKET to the ax
authors' GCS bucket.

**Memory persistence in kube (maintainer, 2026-09-30): MinIO.** "think of using minio features, including its json
support. i have a server". Design (commit b3561b5): MemoryStore interface, FileStore + MinioStore; tags/metadata
for indexing, S3 Select JSON queries (probe; some MinIO releases removed Select -> local fallback, never silent
empty), versioning for proposal provenance, lifecycle for raw outputs; presigned URLs + bucket notifications are
the follow-on that removes the host receiver. ax Tasks cannot mount PVCs, so memory is network-reached.
Server settings go in .env as MINIO_ENDPOINT / MINIO_ACCESS_KEY / MINIO_SECRET_KEY / MINIO_SECURE (+ bucket) --
never print them.

**HarnessX REMOVED (2026-09-30):** harnessx-removal spec implementation-complete. Deterministic outputs proven
byte-identical (benchmarks/measurements/2026-09-30-harnessx-removal-equality/). Retired keys fail with
RetiredConfigError; [harnessx] loads with one warning. Memory store (FileStore/MinioStore) + `remember`,
`ousast improve --memory` (M1/M2 rules + guard), loop Run (alerts->remember->measure->propose->improve) live on ax.
Open: MinIO settings not yet in .env (real-server tests skipped); in-sandbox quick scan yields 0 alerts on PHP
cases (coverage gap starving M1/M2); loop tasks check out origin/main (195 commits behind local).

**Memory server = RustFS (2026-10-02), not MinIO:** S3-compatible at the maintainer's host, bucket `<memory-bucket>`, account `<memory-account>`; settings in `.env` as MINIO_* (and S3_*/AWS_* originals). Verified: put/get, metadata, prefix listing, presigned URLs, S3 Select all work. Maintainer: "it has the featurs. fallback not desired" + "Admin sets it once; agent verifies" -> the store never configures the bucket; it verifies versioning + a lifecycle rule for `runs/` + Select at startup and refuses otherwise (no Select fallback). Agent account gets read-only bucket-config permissions; tests use OUSAST_MEMORY_TEST_BUCKET=<memory-bucket> (the account cannot reach other buckets).

**2026-10-02 state:** legacy cleanup merged (5b96199): module audit now classifies by real import reachability (it had hidden 5 dead modules behind SPEC_OWNED); judge/execution/calibrate/stage_processors/slot_contract removed; [dynamic]/[evidence]/[variants]/[models] patcher retired; reference-only v2 scripts under benchmarks/archive/; old roadmap steering archived; .dockerignore added. MkDocs site (docs/, `mkdocs build --strict`, 14 Mermaid diagrams, docs/rustfs.md = the agent policy). Memory store: fixed per-kind queryable fields with '' placeholders (RustFS breaks on null in the first 1000 rows); real-server contract tests 49/49 on <memory-bucket>. Store-copy tool for the RustFS migration: scratchpad/copy_store.py (all counts matched on a temp prefix); switch pending the harvest merge.

**Naming decision 2026-10-02 (maintainer): no MinIO naming anywhere.** "completly replace all minio references to rustfs (and assume people will use s3 equivalents" -> the store is S3-generic (`S3Store`, `s3://<bucket>[/<prefix>]`, env `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), client = boto3 (extra `s3`), path-style addressing; RustFS is the documented and tested server (docs/rustfs.md). Older notes below that say MinIO/MinioStore/MINIO_* are history. Release: v2.0.0 to be tagged and pushed after the harvest merges and memory switches to RustFS; licences checked 2026-10-02 (v2 five cases OSI; v1 OpenCVE BUSL-1.1 published by decision).

**Memory switched to RustFS 2026-10-02:** `.env` has `OUSAST_MEMORY=s3://<memory-bucket>`; the local store was normalised (776 objects, 2982 rows, 6208 fields filled with "") and copied to the bucket root (all counts matched: 2982 rows, 22 facts, 788 excerpts, 7 programs, 5873 responses, 1793 index entries); read back via open_store with verify_bucket and a Select query. Pre-switch backup: scratchpad/memory-pre-switch (session-local). The local FileStore at ~/ousast-results/plane/memory is now stale: do not write to it; `ousast plane memory-normalise`/copy_store_s3.py are the migration tools.

**v2.0.0 released and pushed 2026-10-02 (838638a, tag v2.0.0; origin/main was 290 commits behind).** The loop tasks that check out origin/main now see current code. Gate lesson: a full pytest run moved to the background by the harness hung 3.5 h because a test shells out to `grep` (= ugrep here) which then waited on stdin; run gates with `< /dev/null`. Open decisions: plane-profile leak flags (verify.flag_b, ms.operation); decision-engine tasks 6.7 remainder, 7-10.

**Migration gotcha (2026-10-02):** the first RustFS copy missed all 788 embedding vectors: they live one level deeper (`embeddings/<model>/<sha>.json`) and `blob_names(prefix)` lists only the top level. copy_store_s3.py now copies every key under a blob prefix (proven: all counts match incl. embeddings 788). The exp-002 agent re-copied the vectors into the live bucket without embedding calls. Also fixed: example rows carried null plane-only instruments (cb85542).

**Second legacy inventory (2026-10-02):** small: remove index.py vector half + `ousast index` + [embeddings]; the HarnessX equality test; unread keys [sandbox] network/workspace_readonly, [complexity] top_k; six status notes. Import-based audit: 0 orphans. Keep improve/, tool_hunter (plane verify imports it), FileStore, evaluate/freeze, benchmarks/learn (cited by records). Local only: .opencode/node_modules 89 MB untracked; worktrees regrow (~1.2 GB).

**Kube move started (2026-10-02):** maintainer: "the plan is to move the whole to a kube system soon". Spec `.kiro/specs/plane-on-kubernetes/` (requirements for review): R1 no host literals (context, registry, addresses, buckets as config), R2 in-cluster reconciler via Services + Secrets, R3 receiver in-cluster or presigned S3, R4 engine as a plane task on a large pool, R5 sizing/autoscaling under ops/k8s, R6 `ousast plane scan <url> --base --head` delta Run (not built yet), R7 prove on kind first then runbook. ax = k8s app (ax-system) scheduling actors on Agent Substrate (ate-system; WorkerPool CRD; one actor per worker; gVisor); one runner image for all tasks.

**Target environment (2026-10-02):** k3s (containerd, gVisor RuntimeClass needed), images + source on GitHub (GHCR, Actions-built, digest-pinned). kind stays a first-class local execution mode ("i would like to have kind as a local exec mode if possible, and keep that"): two profiles, kind (laptop) and k3s (prod), every change proven on kind first. Requirements approved 85107bf/17ac7ad; design in progress.

**Remote exec via the CLI (2026-10-02):** maintainer: "use the cli to trigger the checks in kube and feed back the results, where the exec is just remote instead of local". The reconciler stays the CLI (`--exec local|remote`); in remote mode tasks deliver artifacts to the S3 store (no receiver thread), the CLI polls and prints the same status/attribution. No in-cluster reconciler service in v1 of the move. Pre-push/CI call the CLI in remote mode.

**Design approved (2026-10-02 evening):** PlaneProfile toml per cluster; `--exec local|remote` via kubeconfig + `<ci-service-account>` SA port-forwards (ax-server has NO auth -> never expose via ingress); presigned S3 URLs in the start body for delivery in both profiles (receiver thread + EndpointSlice removed after kind proof); engine as `tasks/engine.py` in the Joern image on `engine-pool` 4Gi/2CPU (two images, one runner contract); Substrate gVisor needs NO RuntimeClass (worker runs runsc from a tarball; node checklist = PodSecurity + tarball reachability + local-path); 8 increments each with a kind proof + measurement record; GH Actions images.yml on v* tags -> GHCR digests -> repin.

**v2.0.1 published (2026-10-02):** v2.0.0 was tagged but never released (release job failed at whole-tree ruff). v2.0.1 = first published 2.x: Apache-2.0 LICENSE, GitHub release with wheel/sdist, images public on GHCR: ghcr.io/norandom/openultrasast@sha256:19294248d7f7... (scan image) and ghcr.io/norandom/openultrasast-runner@sha256:44706729615... (plane runner); release.yml `images` job pushes both on v* tags.

**Host and kind (2026-10-04):** the dev host is a SERVER VM (7.7 GB), not a laptop -- say so. kind stays a key, first-class setup next to k3s. Substrate's kind overlay installs Jaeger + OTel collector + Prometheus (otel-system): 930 MiB = 40% of kind's 2.3 GB; scaled to 0 on 10-04 (kind node 2.66 -> 1.88 GiB), ax smoke still done, no exporter errors. Making up.sh skip observability by default (opt-in flag). Maintainer adding k3s: 2 nodes x 6 GB, engine pins as Jobs (branch engine-k8s), one engine container per node.

**How to apply:** no new HarnessX features; new concerns become plane tasks; the removal is its own spec gated on
the increment result; keep the inventory of HarnessX touchpoints current before removing. Related:
[[independent-eval-v1-state-2026-09]], [[dev-tokens-are-tool-io]], [[harnessx-rulesets-spec]].
