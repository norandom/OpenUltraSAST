---
name: probe-must-include-every-layer
description: A probe that bypasses a layer (cache, reuse, CLI) cannot clear that layer; 13.3 wall was the reuse cache, not the engine
metadata:
  type: feedback
---

On 2026-09-23 the PHP transfer replay (pre-push 13.3) spent every case in a slow evidence pass. I probed the
ENGINE directly, found a real output blow-up (1,845 context rows/request), fixed it (3c195c9), declared it the
cause — and the rerun was unchanged. The actual wall was `ArtifactCache._make_room` rescanning the whole cache
on every publication (quadratic; 0.68 s/scan at 12k entries), fixed in 7cf256b; after it the 22k-request
evidence pass took ~19 min instead of never finishing. The probe skipped the reuse layer, so it could never
have seen it.

**Why:** "prove the instrument read its input" also means "prove the instrument exercises the same layers as
the failing run". The tell was there: engine idle, `pre-push` Python at 83% CPU, portions growing 13→31→51 min.

**How to apply:** before naming a cause from a probe, sample the failing process in flight (which process is on
CPU, is the engine even running) and compare against the probe's timings; if the probe is 5-10x faster than the
real run, the probe is missing a layer. Also: replay reuse caches are ~1.2 GB each and the disk is ~95% full —
delete a stopped run's cache. Related: [[reopen-a-zero-result]], [[freeze-source-for-long-runs]].

**Update, same day — the method that ended the loop:** `benchmarks/push/python_overhead.py` runs the real
`replay()` on real PMPro pins with a stub `JoernBackend` answering recorded real rows instantly (~1 min, sampling
profiler on). It found the last two Python walls in one pass (ruleset re-parsed per region; per-row anchor
decoding). Run it BEFORE any multi-hour Joern replay, and size the replay's budget from the question count first:
a push can select 2,500 PHP questions (~6 h of engine) where the census selects 406. Every replay case also writes
`<case>.profile.txt` via `OUSAST_SAMPLE_PROFILE`.
