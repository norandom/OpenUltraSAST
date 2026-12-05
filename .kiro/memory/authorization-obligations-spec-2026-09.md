---
name: authorization-obligations-spec-2026-09
description: The authorization-obligations spec (absence bugs as obligations), its state, key design decisions and the user's framing
metadata:
  type: project
---

`.kiro/specs/authorization-obligations` — drafted, approved (requirements, design, tasks) by the user on 2026-09-05, `ready_for_implementation`, not yet implemented. Six task groups: closed facts + obligation shapes; operations/dischargers, sibling consistency, declared policy, Dominance protocol, checker; MAP wiring, reports, rank, hunter intent; corpus harvest mode `handler_context` + `obligation` label + LOO per kind; `obligations` lever with pending policy clauses; validation.

**Why:** the user called absence mechanisms (IDOR, missing auth guard, permissive defaults, identity from request body) "super interesting" and wanted "a concept that goes beyond vulnerability hunting". Grounding example: `vampi-books-get-by-title`, where the only difference is a constraint `user=user` bound from the validated token. The concept: an operation carries obligations; the application's policy comes from sibling-handler consistency and an optional declared policy file; findings stay at `suspicion` with `consistency_violation` / `declared_policy_violation` / `function_local` as data labels; the tool never writes policy; the hunter only annotates intent.

**How to apply:** implement RED-first per group with the kiro reviewer; nothing waits on `reachability-flow-model` because path awareness enters through the `Dominance` protocol plus an optional `PathRecord`; when reachability lands, pass paths; when guard-dominance lands, swap the implementation. Open choice recorded in tasks notes: sibling grouping keys on (router/module, resource token). Related: [[corpus-seeded-mechanisms-state-2026-09]], [[pair-corpus-honesty-state-2026-09]].
