# Handover -- 2026-11-30

One page, as the roadmap of 2026-11-30 asks. The plan in force is the top section of
`.kiro/steering/roadmap.md`; where this page and the roadmap differ, the roadmap wins. The handover of
2026-11-29 (2,604 lines, the contributor-scan sessions) is kept beside this file as
`handover-2026-11-29.md`; its "Next, in order" is void.

This file is tracked in git since 2026-12-05 (machine switch); the Claude memory copy is in `.kiro/memory/`.

## The line of work

One line until it is read: **the driver** (`.kiro/specs/dspy-driver/`). The driver is the model-driven
hunter, a DSPy program in `src/openultrasast/hunt/`. Today it receives neither the access-control
prover's trace nor anything from Joern. Stage one wires both in and measures the result by example.

The product: a safety net that produces evidence about a pushed change.

## The last number

None new. The last detection measurement is of 2026-10-31 (`benchmarks/measurements/`). Nothing was
measured on 2026-11-30: the day was a project review and the re-plan.

## State

- main = origin/main = `1713152`, pushed 2026-11-30. Ten commits since `7ecd60e`. Read CI before building
  on it: the local whole suite was not run, and three commits in the middle (`1aad435` to `e22bd42`) do not
  import, because two staged renames were swept into a spec commit; `b975acb` completes the move.
- `dspy-driver`: requirements, design and tasks approved. Nothing of it is built.
- C1 of the cut is done (`b975acb`): `openultrasast.memory` and `openultrasast.budget` are out of the plane
  package. `memory.py` still imports the plane lazily in `open_store()` and `seed()`.
- Superseded or retired on 2026-11-30: `contributor-scan`, `learned-decision-engine`,
  `reachability-flow-model`, `authorization-obligations`, `finding-feedback-loop`, `flow-aware-ranking`,
  `zero-with-a-reason`, `ir-consolidation`, `mcp-shift-left-agent`, `plane-on-kubernetes`,
  `ai-service-plane`. `hunter-learning-loop` is built and takes no new work. `search-with-proof` is
  deferred. `valid-detection-benchmark` and `detection-core` are frozen as built.
- HarnessX is gone from the tree since 2026-09-30.

## Next step, and its measurement

`dspy-driver` task 1, on the new machine:

1. Task 1.1: the book's manifest and the fetch command. Ten repositories, in `tasks.md`. Done when one
   command fetches all ten into an empty directory and reports both revisions present.
2. Task 1.2: every label read against its fix diff (openniw and vibe-trading first), two ordinary changes
   per repository read by hand, the list of thirty to the maintainer, then the freeze digest.
3. Tasks 2 and 3: the two producers, the cache, the vote, the pages.
4. **E0** (task 4.2), no model call: per family, how many of five vulnerable examples carry an annotation
   that covers the labelled function. Ready at four of five.
5. **E1** (task 5.2), ceiling 10 USD: three arms (no annotation, prover trace, Joern results), three
   samples, found on two of three. The mark: the annotated arm finds at least two more of five than the
   arm without, with no more suspicions per ordinary change. If no family meets it, stop and bring the
   miss causes to the maintainer.

Later stages (E2 to E6, the case memory, the curator) have no criteria until E1 is read. Do not build for
them.

## After E1 is read, not before

- The cut, C2 to C6 of the roadmap: delete the plane executor, the AX and kube code, reduce to one image,
  fix the docs, and move the vulnerable sample code to an orphan `samples` branch (forward only).
- A follow-up spec for proof: Docker on a dedicated runner, no external sandbox.

## The new machine

- Carry by hand: `.env`; `benchmarks/unseen/private/` and `benchmarks/search/private/` (the
  reserved-repository guard reads them); this file. The results directory (`~/ousast-results`, 14 GB) and
  the cache (`~/.cache/openultrasast`) are not needed for stage one.
- Build the image from HEAD before any recorded Joern run. The image on the old machine is of `88ea171`.
- The old machine had 2.1 GB free. No repository of the example book was cloned there.

## Open for the maintainer

- The spend ceiling of the compile stage, when it opens.
- What the runner of the follow-up proof spec may hold (keys, network reach), since Docker is its only wall.
- The 30 second hook deadline (M2): no task owns graph reuse.
- Whether the three commits that do not import are left as they are (they are pushed).
- The governed run 11.6: a second reviewer or a recorded single-maintainer rule. It waits for a gain in E1
  and later stages in any case.

## Rules that bind

- Before any work: name the line it is on and the number it moves. If there is none, it is plumbing and
  needs the maintainer's word.
- Admission and evaluation populations never train and are never read by the driver work.
- A zero proves its instrument: bytes read, exit status, in the shipped image.
- Both API keys unset unless a paid run is in progress. Never print `.env`. Never scan this working tree.
- Work on main. Commit and push on the maintainer's word. ASCII and plain English in written files.
