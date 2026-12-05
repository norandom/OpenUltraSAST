---
name: reopen-a-zero-result
description: When the user says a result makes no sense, reopen it — twice now the conclusion was wrong, not the user
metadata:
  type: feedback
---

On 2026-09-20 I reported twice that PHP analysis produced nothing on Paid Memberships Pro. The user pushed
back both times with a short signal ("we updated joern, this is fixed", then "ok, but it makes no sense"),
and both times the conclusion was wrong:

1. I had measured with a six-day-old image pinned to the Joern release the bug was diagnosed against.
2. The census harness ordered its verdict on question completion before findings, so a family with 18
   findings and no completed question reported "asked but no question completed". PMPro had been finding a
   real SQL injection the whole time.

**Why:** a uniform zero whose cost tracks whatever budget you give it (363 s against a 300 s ceiling, 1,874 s
against 1,800 s) is a load or reporting failure, not a slow analysis. A genuinely slow analysis completes
some questions. Reaching for "it is just runtime" explained the number without explaining the shape.

**How to apply:** when a result is zero across every family or every case, suspect the instrument before
writing it up, and check the reporting path as well as the engine — this project's rule about verifying the
instrument covers unreadable inputs, and this was a readable input with a broken verdict. When the user
questions a conclusion in a few words, treat it as a pointer to something specific they can see and you
cannot. See [[joern-gated-tests-run-nowhere]].
