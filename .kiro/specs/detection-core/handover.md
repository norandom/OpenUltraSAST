# detection-core session handover (checkpoint 2026-10-31, evening)

State: all work committed and pushed. HEAD 2c594b2 == origin/main. Tree clean except this
file (untracked session doc, intentionally uncommitted). The access-control arm is PARKED.

## Done 2026-10-31 (final gated round, complete; all reviewer-approved)

- dc28325: unique-declaration member-call binding in resolution.py -- x.method() binds
  complete iff exactly ONE same-name method declaration exists repository-wide; collisions
  stay candidate sets; module-level functions never bind. RED->GREEN, keyword regression
  856 passed, JAVA_AUDITOR fixture repaired to a genuine collision.
- Measurement 1 (in-family sites): zero movement -- 0 unique-name member calls exist at the
  recognized admission sites; unresolved mass = framework callee names + imported bare
  names (classifier, nonzero reads).
- Screens: all 264 admission records byte-identical at dc28325 (fixed-side screen needed a
  fix: never double-apply _fixed_side_change to already-swapped frozen records); dev pool
  has 23,112 binding fires.
- Measurement 2 (dev, ac-four-arm-2/cacfon, dc28325 + 13.3 facts = single-lever isolation,
  express pack excluded): complete-share 11.9 -> 19.2% (+360,478, exact conservation,
  unresolved unchanged), recall 8/23, location 25/93, FA 5.2/100 ALL identical; 5 ordinary
  none->indeterminate; 0 failures; 483/483 nonzero reads.
- Measurement 3 (ac-admission-3, fresh freeze, criteria byte-identical to runs 1-2):
  NO-GO #3, same four gates, 0/12 pairs; 264/264 fresh dc28325-stamped records.
- 2c594b2: parking recorded (detection-quality.md "Final gated round outcome: ARM PARKED",
  tasks.md 8.2 _Parked_ annotation, measurement NOTES). Rule-11 fallback now applies
  (narrowed one-ecosystem advisory product + proof-based BLOCK).
- Instrument lessons re-learned (rule 8): hist clones are bare + sparse-checkout -- screens
  must worktree add then _verify_checkout, else plausible zero reads (caught twice);
  prove the field name before counting (instrument_bytes vs instrument.hook_bytes_read).

## ROOT CAUSE (why the arm failed 0/12 three times; for the next strategy review)

Simple form: **failing at reachability first, constraint modeling second -- and they are the
same hole.** The funnel dies at reachability (0 operations ever *checked* on any vulnerable
side, so the constraint stage never ran; that is what pins recall at 0). Where reachability
did survive (malla), constraint modeling then failed (no discharger model for its auth
helpers -> 11 false alarms, 0 catches). Both failures are one missing object: **a semantic
model of the framework**. Entries, callbacks, operations, and guards are all framework
semantics, and vendored framework code is excluded from analysis by design
(`source.product_files` / `is_vendored`), leaving only name tables (route regexes, operation
call names) with no control-flow or obligation semantics.

### Layer 1 -- why the binding (and any resolution lever) moved nothing on admission

The binding resolves calls to declarations in the repository's own product tree. At the
admission sites the callee names occur ZERO times in that tree (classifier, nonzero reads):

- matrix site:        687 member calls -> 0 repo declarations for the name
- fastapi-users site: 146 member calls -> 0 repo declarations
- dbhub site:        1182 member calls -> 0 repo declarations

`this.bridge.getRoom(...)`, `router.get(...)`, `client.query(...)` are framework methods;
their declarations live in node_modules/site-packages, which the index excludes by design.
Nothing to bind to. On the dev pool the same names often are repo-declared (Jenkins
plugins, Kimai services) -- hence +360,478 complete calls there and 0 on admission.

### Layer 2 -- where the path dies per site (and what kind of edge is missing)

Pair correctness requires vulnerable side UNGUARDED **and** fixed side DISCHARGED
(admission_scoring: `detected = vuln == "unguarded"`, `pair_correct = detected and fixed ==
"discharged"`). Neither half can complete:

| site | entries | where reachability breaks | kind of missing edge |
|---|---|---|---|
| matrix onJoinedNewRoom | 0 | before the entry | event-listener registration -- not a route shape; framework_unrecognised |
| dbhub scanTokenMySQL | 3, 0 reached | before/into the entry | MCP tool handler -- not express-shaped; framework_unrecognised + parse_failed |
| fastapi-users get_oauth_associate_router | 16, 1 reached | entry -> site | router.get("/x", handler) is a CALLBACK REGISTRATION; must know the framework invokes it later; site is a factory whose closures register the routes |
| all three | -- | site -> operation | db.query(...) -- call into vendored code the index excludes |
| malla (contrast) | 161 | path COMPLETES | constraint stage fails instead: no discharger facts for malla's auth helpers -> 11 ordinary false alarms, 0 catches |

The entry model has one paradigm: route-shaped handlers matched by name-regex fact packs.
The pilot's in-family apps are an event bridge, an MCP server, and a router factory.

### Layer 3 -- the gate was arithmetically unreachable regardless

The pilot holds 3 of 12 pairs in-family (detection-quality rule 6). With pair_correct
requiring "unguarded" on the vulnerable side, a PERFECT access_control-only arm scores
3/12 = 0.25 against min_pair_correctness 0.5 and min_fix_recall 0.5 (needs 6/12). The gate
was impossible for this arm on this population from the day the criteria were pre-registered.
That is why three rounds of real improvements (coverage 4/12 -> 8/12; dev complete-share
11.9 -> 19.2) left the terminal number at 0: the levers were real, but the gate was decided
upstream by app-shape coverage and family mix.

### Process lesson

`unchecked_by_reason` said framework_unrecognised / unreached from round 1. It was read as
"needs more fact packs" (a lever inside the architecture) when it meant "the entry model
does not represent these application shapes" (a claim about the architecture). Each gated
round optimized a proxy metric the gate did not depend on.

### What a future admissible arm would need (pick explicitly at the next strategy review)

1. Entry models for non-route handler shapes (MCP tools, event registrations, router
   factories/callbacks) -- a new fact KIND and consumer semantics, not more packs; or
2. Framework discharger/operation semantics for the frameworks it recognizes (fixes the
   malla false-alarm mode); or
3. Population/gate calibration that makes thresholds reachable: in-family >= 6 pairs for
   0.5 on n=12, or family-scoped denominators (score the 3 in-family pairs separately with
   Wilson bands). Cheapest option; pure calibration, no code.

The binding itself ships regardless -- strict improvement wherever repo-declared names exist.

## Next: task 8.3, then 8.4 (integration group; no admission runs required)

1. 8.3 pre-push hook consumes the core consumer contract: pre-push-safety-net builds
   PushRequest and consumes PushVerdict via core/consumer.py; budget from the measured
   per-class derivation; one real dev-pool push E2E. Done when an E2E hook run on a
   dev-pool repo emits a PushVerdict with witnesses/reasons and a measured-class budget.
2. 8.4 proof layer attaches demonstrated evidence to verdicts: search-with-proof attaches
   proof artifacts to PushVerdict claims; BLOCK only on proven claims; bounded-silence
   entries stay advisory. Done when a demonstrated-finding fixture blocks and an unproven
   claim stays advisory in a test.
3. The rule-11 fallback product (one-ecosystem advisory + proof-based BLOCK) is a NEW
   workstream decision for the maintainer, not detection-core scope.

## Known pre-existing debt (unchanged; file separately, not chargeable to detection-core)

tests/test_independent_population.py fails on clean HEAD (2026-10-12 artifacts);
tests/test_prover_scenarios.py has 2 ruff errors + format drift (13.2 debt).

## Working rules (unchanged)

Pool measures never trains; instrument rule (prove nonzero reads, prove field names);
selective git add, never -A; heredoc trap: never `python - <<EOF < /dev/null`; TDD judged
by PRINTED exit code; verify git state before any commit claim.
