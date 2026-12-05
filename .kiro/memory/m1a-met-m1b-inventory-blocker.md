---
name: m1a-met-m1b-inventory-blocker
description: M1a met 2026-09-16; M1b 10.1-10.3 verified; remaining vetoes blocked on exporting the enumerated operation inventory
metadata: 
  node_type: memory
  type: project
  originSessionId: c09e30b2-39a4-4564-bc31-6ea71ffaa198
  modified: 2026-09-16T14:03:31.137Z
---

Release milestone M1a was met on 2026-09-16 (pre-push-safety-net). M1b tasks 10.1 to 10.3 are
verified; 10.4 is the new prerequisite blocking the rest.

The non-obvious finding, which cost a full measurement cycle to establish: the last two
admission vetoes cannot be scoped or relaxed. A taint answer reports traced flows, so an
absent row means either that the operation does not exist in the base or that it exists and
no traced flow reached it. `dynamic_external_or_depth_context_unresolved` exists to stop the
second being read as the first. Removing or narrowing it converts a wrong absence into a
wrong "new" finding. But it is computed over every in-scope method, so on any real Express
application ordinary framework and dependency calls make it permanently true. It can neither
be discharged nor safely removed, and that is why the tool reports nothing on real projects.

**Why:** the user wants a rollout GO, and the instinct on seeing an always-on veto is to
delete or narrow it. That is unsound here and produces exactly the false alerts the project
cannot afford.

**How to apply:** the resolution is new evidence, not a relaxed rule. Export the operations
the query actually enumerated in a question's scope, separately from the flows it traced
(task 10.4). Absence is then established from the inventory, while a traced-flow claim still
requires complete reachability. Vendor exclusion stops being a global completion veto for the
same reason. Full reasoning is in `.kiro/specs/pre-push-safety-net/m1a-recorded-vetoes.md`.
Related: [[overlay-gaps-diagnosis-2026-09]], [[detection-goal]].
