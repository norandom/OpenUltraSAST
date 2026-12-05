---
name: corpus-defects-blocking-measurement
description: "Three corpus/harness defects that cap every measured detection number, found 2026-09-05"
metadata: 
  node_type: memory
  type: project
  originSessionId: 78a1b949-b791-49a8-b952-64e059b81db8
  modified: 2026-09-06T05:33:37.289Z
---

Measured 2026-09-05 while wiring the obligations checker to the real pair corpus:

- **Five vibe-py twins are byte-identical** once the provenance header is stripped:
  `dsvw-dsvw-do-get`, `python-insecure-app-main-try-hack-me`, `pythonssti-main-read-root`,
  `vampi-books-get-by-title`, `vulnpy-deserialization-do-pickle-load`. No detector can be loud on the
  vulnerable side and silent on the fixed one, so the vibe-py ceiling is 30/35, not 35/35. The other
  slices (agent-vfc 29, vfc-js 17, vfc 176) have none.
- **TypeScript has no grammar.** `pyproject.toml` declares tree-sitter python, javascript, c, cpp and
  java but not typescript, so `parse_file` returns `language_unsupported` for every `.ts`/`.tsx` row
  (18 agent-vfc rows plus the supplieradvisor, capgo, zoonk and new-erp absence rows). Adding
  `tree-sitter-typescript` to the semantic extra is the cheapest corpus unblock available.
- **Excerpts carry no registration context.** Vendored Python absence excerpts are the handler
  function alone, so no entry point is named and anything gated on "reached from an entry point"
  reports nothing. Appending the real `app.add_url_rule(...)` line to the vampi excerpt makes the
  obligations chain fire end to end. The `handler_context` harvest mode (added 2026-09-05) exists to
  supply this; the rows still need re-harvesting.

**Why:** these three cap every recall number the project reports, independently of detector quality,
so "the detector is weak" and "the corpus cannot express the answer" were indistinguishable before
this measurement.

**How to apply:** subtract the unscorable rows before quoting a slice score, and fix the corpus
defect before tuning a detector against it. Related: [[closed-loop-train-on-test-leak]],
[[pair-corpus-honesty-state-2026-09]], [[overlay-gaps-diagnosis-2026-09]].

**2026-10-01, pointer pairs are not fixes:** 80 kolega-ai-dev vibe-py pointer pairs have parent == commit (the 'fixed' side is the `_wrk_gate` guard the still-vulnerable function calls) and 28 Real-Vuln-Benchmark traps point at a different handler of the same snapshot (4 of them are labelled positives elsewhere). Their fixed-side negatives were invented; dropped in 658f2d5. Real negative groups now: injection 33, untrusted_destination 8, path 3, output_encoding 1, deserialization 0, access_control 0 -- only injection reaches the decision-engine floor.

**Fixed 2026-10-01 (53c9a7c):** `benchmarks/pairs/advisory-fixes/` -- 97 real fix-commit pairs (309 advisories examined, 212 rejected with reasons, verified function-on-both-sides-and-changed), 7 languages, no framework > 25%, 90 permissive / 7 copyleft licences. Negative groups now: untrusted_destination 25, path 21, output_encoding 22, deserialization 21, access_control 20 (no margin), injection 33; config_secrets 2 and memory 5 still short. Use this catalog, not vibe-py pointer pairs, for negatives.

**2026-10-02, positives-only groups are a DATA gap (ef6945e):** 94 of 98 positives-only repository groups are the vibe-py pointer pairs whose 'fixed' side is another function of the same snapshot (0 of 108 contain the labelled function); 3 dev-php recipes have no fixed pin; 1 v2 case's fix did not change the function. The excerpt-matcher fix (JS object-literal methods, Perl sub, C/C++ declarations, C#, TS defaults, `$` identifiers, paren-aware body scan) recovered 16 negatives + 17 positives (memory 904 -> 937 examples) but positives-only groups stay 98 -> 99. Only real fix commits for those repos (or excluding them from pooled AUC) remove the inflation; within-pair AUC already excludes them. Also: build_features restored 36 rows the ingest index had wrongly skipped after a drop. New plane-profile leak flags: agree.final, verify.votes for injection (0.23, 48 pairs).
