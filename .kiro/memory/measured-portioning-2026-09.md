---
name: measured-portioning-2026-09
description: 7.9 — portion sizing from engine-reported per-answer cost; 281/406 vs 153; why 7.8 lost completion
metadata:
  type: project
---

Contributor-scan 7.9 (commits 1b28465, d930f5b, cda679c, 2026-09-23): taint.sc streams per-answer `ms`, carried
as reserved `__timing__`; `_PortionSizer` budgets predicted seconds from per-family rates and a MEASURED fixed
start (22-24 s on PMPro, not the assumed 70 s); a kill's culprit (first unanswered id) is asked alone later.
PMPro 500 regions/3600 s: 281/406 completed vs 153 (7.7) and 131 (7.8), zero kills, target still entailed.

**Why:** 7.8's completion loss was a sizer death spiral caused by an assumed constant, not expensive families —
the recorded diagnosis ("next lever: transient vs expensive") was wrong until the old trace was re-read.

**How to apply:** when a tuning result disappoints, re-read the raw trace before accepting the written
diagnosis; replace assumed cost constants with engine-reported measurements. Remaining gaps: 99 questions held
by the arbitration reserve, access_control/config/prototype never reached (ranked last), findings unadjudicated.
Related: [[reopen-a-zero-result]], [[freeze-source-for-long-runs]].
