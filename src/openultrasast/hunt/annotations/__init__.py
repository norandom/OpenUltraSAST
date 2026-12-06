"""The prover's trace and Joern's results as driver annotations: ordered text, or one stated cause.

Two producers of the dspy driver stage one (design.md, "Producer `trace`" and "Producer `joern`"):
the `trace` producer runs one `prove_change` per change and renders the changed function's traces as
ordered text; the `joern` producer builds the head revision's graph once per revision through
`JoernBackend` and asks, per changed function, the taint query with the `path` spec of the file's
language and the dominance query with the `access_control` spec. Each hands the driver either the
ordered text or one cause from the closed list of its own.

Split in task 2.6 (design.md, Amendment 6) with no change of behaviour; each module states its part of the contract:

* `trace_producer`: the `trace` producer, its closed cause list and the first check of task 2.1.
* `shared`: what every part of the `joern` producer reads when a row is asked -- the closed cause list and what each
  cause means, the producer version, the question families and the parameters each question is sent.
* `engine_edge`: the process edge and the instrument that meters every engine invocation.
* `commit_export`: the export of the keyed commit, and what git says about the checkout.
* `engine_session`: one graph per revision, the closed input set, and what the operator loses.
* `asked_subject`: the subject of a row's questions; decorator lines and module-level lines.
* `engine_answers`: which of the engine's rows are about the asked subject, and their rendering.
* `engine_row`: the row the engine computes; the reason that names its failure; the known gaps.
* `cache_key`: the key of a row in the memory store, or why the cache is off for it.
* `cache`: the stored entries, the `joern` producer with its cache, and the model answers.

This module passes on the public names, and other modules import them from here; the tests reach the parts.
"""

from __future__ import annotations

from .cache import (
    ANSWER_CACHE_PREFIX,
    JOERN,
    JOERN_CACHE_PREFIX,
    JOERN_CACHE_STATES,
    JOERN_STORED_FAILURES,
    CacheEntryUnreadable,
    answer_key,
    get_answer,
    joern_producer,
    put_answer,
)
from .shared import JOERN_CAUSES, JOERN_COLUMNS, JOERN_IMAGE_ENV, JOERN_VERSION
from .trace_producer import TRACE, TRACE_CAUSES, TRACE_COLUMNS, TRACE_UNDECIDED, TRACE_VERSION

__all__ = [
    "ANSWER_CACHE_PREFIX",
    "JOERN",
    "JOERN_CACHE_PREFIX",
    "JOERN_CACHE_STATES",
    "JOERN_CAUSES",
    "JOERN_COLUMNS",
    "JOERN_IMAGE_ENV",
    "JOERN_STORED_FAILURES",
    "JOERN_VERSION",
    "TRACE",
    "TRACE_CAUSES",
    "TRACE_COLUMNS",
    "TRACE_UNDECIDED",
    "TRACE_VERSION",
    "CacheEntryUnreadable",
    "answer_key",
    "get_answer",
    "joern_producer",
    "put_answer",
]
