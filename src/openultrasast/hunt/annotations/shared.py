"""What every part of the Joern producer reads when a row is asked: the closed cause list and the producer version, the
two question families, the language and spec lookups, the parameters each question is sent, and the Joern version.

The parts of the producer read these names through this module (`shared.NAME`), never as copies of their own, so one
assignment here reaches every reader at once: the row the engine computes, the key it is stored under and the entry
read back. A test that replaces one of them (a spec, the family, the producer version, the cause statement) replaces
it for all of them, as it did when the producer was one module.

The joern producer's causes, and what each one means:

* "no source-to-sink path" is the RESULT of a taint query that ran. It is only ever recorded over
  a graph whose own census lists the location's file, for a function the graph holds (`engine_answers`),
  and from a taint answer that is a list closed by the engine's `operation_inventory_complete`
  marker, so a query about an input the engine never opened, or about a function it never
  resolved, cannot read as a clean result.
* "language not supported" is a failure: the file's language has no `path` taint spec and no
  `access_control` dominance spec, so there is no question to ask.
* "function not found in graph" is a failure (design.md, Amendment 3): the engine ran, exited 0
  over a graph of nonzero bytes, and its own account says the graph does not hold the asked
  subject. `provenance.joern.reason` names which account: "dominance_function_unresolved" (no
  method of the asked file is the subject), "dominance_scope_empty" (the graph holds no method of
  the file at all), "source_file_absent_from_graph" (the census does not list the file).
* "source could not be read" is a failure (Amendment 3): the producer could not read the checkout,
  or could not write its commit out for the engine; the reason is "source_unreadable: <what
  failed>" (git or the file system in its own words, or the export's refusal).
* "engine did not start" is the statement for every OTHER engine-side failure to deliver a usable
  run over the input: an engine that is not installed, one that exits nonzero, one whose census
  cannot be read, a graph that holds no file at all (zero source bytes), a build the backend
  refused by name, and an answer that cannot be read as one. The closed list has one statement for
  all of them and `provenance.joern.reason` names which one it was ("engine_did_not_start",
  "engine_did_not_start: no home directory for the engine (<the error>)" (TMPDIR refused the engine's
  HOME; the checkout itself was read), "engine_exit_1" (and, after a colon, the line of the output that
  names the exception, when one does), "engine_undecodable" (output that is not UTF-8), "no_source_bytes",
  "engine_build_refused: <the backend's own words>" (a refused raw graph after a failed overlay step among them,
  with the line that step printed), "taint_answer_not_a_list",
  "taint_inventory_missing", "taint_row_unlocated", "dominance_answer_not_a_list",
  "dominance_context_missing", "dominance_row_unlocated", "engine_failure"). The two
  `_row_unlocated` reasons are a row in the asked file whose own line is missing or -1, so it
  cannot be placed inside or outside the asked span.
* "engine timed out" is reserved for a timeout the instrument observed.
* "engine out of memory" is a failure (Amendment 18): a failed build or question whose output, exit status or
  cgroup OOM-kill count shows memory exhaustion (`engine_edge`). The reason is "engine_out_of_memory: <the line
  that names it>" (`java.lang.OutOfMemoryError: Java heap space`, "Killed", or the evidence when no line does).
  A process killed without confirmed memory exhaustion reads "engine did not start" with reason `engine_killed`.
* A source the tree-sitter grammar rejects is "source could not be read" too (Amendment 18): the reason is
  "source_parse_failed: <path>: source parse failed", never an exception's class name under "engine did not start".

Every reason above maps to one statement of the closed list (`_cause_statement`). The list is the four
statements of design.md "Producer `joern`", the two of Amendment 3 (task 2.5) and the one of Amendment 18 (task
4.4), added last so the place of every other statement stays.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

# Read by the other parts as `shared.NAME` (the module docstring): the `as` form says they are passed on.
from ...cpg.backend import joern_version as joern_version
from ...cpg.census import CensusContractError
from ...model.dominance import request_params as dominance_params
from ...model.specs import DominanceSpec, TaintSpec
from ...model.specs import dominance_specs as dominance_specs
from ...model.specs import taint_specs as taint_specs
from ...model.taint import request_params as taint_params
from ...preprocess import detect_language as detect_language
from .route_registrars import load_route_registrars

if TYPE_CHECKING:
    from .asked_subject import _Asked

# Version 2 (task 2.5): a failure to find the asked subject in the graph and an unreadable source have statements of
# their own, and a changed decorator line is asked as the function it decorates. Rows and stored entries of version 1
# say otherwise for the same input; the version is a key part, so none of them is served.
# Version 3 (task 2.8): a repeated method name resolves by Joern's numbered name on the subject's own lines, and the
# taint query is sent that name, so a setter beside its getter no longer reads "function not found in graph"; a row
# of the name or the numbered name that starts on the subject and ends with it is taken before any other, so a
# function of the subject's name written inside it no longer takes its place (`engine_answers._resolved`). The
# digest of this package's modules (key part `modules`) already voids every entry of version 2; the version says so
# in each row's record (`provenance.joern.version`) too, where no key is read.
# Version 4 (task 4.4 part b): a failure that shows memory exhaustion reads "engine out of memory", every failed call's
# reason carries the line that names its cause, a failed overlay step ends the session, and a source the parser
# rejects reads "source could not be read". No failure is stored, so only the record of a row says the difference.
# Version 5 (task 4.6): an apparent answer over an incomplete graph or recovered engine work is a failed annotation,
# stated "engine work degraded". Such a row was never stored, but the version also records the changed semantics.
# Version 6 (task 4.7): a row that asks no question reports its shared start-up/census status, not the status left by
# an earlier row's query. A failed shared build still reports that build's decisive status.
# Version 7 (engine-change-scoped-analysis task 3.1): rows carry the complete build-proof/question field set and the
# cache identity names the census contract, so version-6 rows cannot be reused under the stronger evidence contract.
JOERN_VERSION = "7"
JOERN_COLUMNS = ("flows", "dominance")
JOERN_CAUSES = (
    "no source-to-sink path",
    "language not supported",
    "engine did not start",
    "engine timed out",
    "function not found in graph",
    "source could not be read",
    "engine out of memory",
    "engine work degraded",
)
JOERN_IMAGE_ENV = "OUSAST_ENGINE_IMAGE_DIGEST"
# On the Context: the change's engine sessions by build language (`engine_session._engine_session`, task 2.9).
_ENGINE_KEY = "joern_engine"
# The two questions of a row: the `path` taint family and the `access_control` dominance family.
_TAINT_FAMILY = "path"
_DOMINANCE_FAMILY = "access_control"


# The reasons stated as "function not found in graph": the engine ran over a graph of nonzero bytes, and its own
# account says the graph does not hold the asked subject -- no method of the file is it, the file has no method at
# all, or the census does not list the file.
_NOT_IN_GRAPH = frozenset({"dominance_function_unresolved", "dominance_scope_empty", "source_file_absent_from_graph"})
# The reason stated as "source could not be read", with what failed after the colon: the checkout (git, the file
# system) or the export of its commit.
_SOURCE_UNREADABLE = "source_unreadable"
# The reason stated as "source could not be read" for a source the tree-sitter grammar rejects, with the parser's words.
_SOURCE_PARSE_FAILED = "source_parse_failed"
# The reason stated as "engine out of memory", with the line of the engine's output that names it.
_OUT_OF_MEMORY = "engine_out_of_memory"
# The engine returned a row only after incomplete or failed work. Neither can be presented as a clean empty result.
_GRAPH_INCOMPLETE = "graph_incomplete"
_ENGINE_RECOVERED = "engine_recovered"
_SOURCE_EVIDENCE_CODES = frozenset({"source_path_escape", "source_unreadable"})


def _evidence_reason(error: CensusContractError) -> str:
    """The bounded E0 reason for one typed build-evidence refusal."""
    contract_reason = f"census_contract_{error.code}"
    if error.code in _SOURCE_EVIDENCE_CODES:
        return f"{_SOURCE_UNREADABLE}: {contract_reason}: {error.detail}"[:240]
    return f"engine_failure: {contract_reason}"


def _cause_statement(reason: str) -> str:
    """The closed-list statement a failure hands the driver in place of a result.

    A timeout, memory exhaustion (`engine_out_of_memory`, with or without its line), an unsupported language, a
    subject the graph does not hold (`_NOT_IN_GRAPH`) and a source the producer could not read or parse
    (`source_unreadable: ...`, `source_parse_failed: ...`) each have their own statement. Every other failure to
    deliver a usable run over the input is stated as "engine did not start", and `provenance.joern.reason`
    names which one it was.
    """
    if reason == "language_unsupported":
        return JOERN_CAUSES[1]
    if reason == "engine_timeout":
        return JOERN_CAUSES[3]
    if reason == _OUT_OF_MEMORY or reason.startswith(f"{_OUT_OF_MEMORY}: "):
        return JOERN_CAUSES[6]
    if reason.startswith((f"{_GRAPH_INCOMPLETE}: ", f"{_ENGINE_RECOVERED}: ")):
        return JOERN_CAUSES[7]
    if reason in _NOT_IN_GRAPH:
        return JOERN_CAUSES[4]
    if reason.startswith((f"{_SOURCE_UNREADABLE}: ", f"{_SOURCE_PARSE_FAILED}: ")):
        return JOERN_CAUSES[5]
    return JOERN_CAUSES[2]


def _version_text() -> str | None:
    """The Joern version of the installation the backend will invoke, or None when there is none."""
    version = joern_version()
    return ".".join(str(part) for part in version) if version is not None else None


def _requests(
    taint_spec: TaintSpec,
    dominance_spec: DominanceSpec,
    asked: _Asked,
    function: str | None = None,
    *,
    language: str,
) -> dict[str, dict[str, object]]:
    """The parameters each question is sent: what `_joern` sends and what the cache key records.

    Dominance is asked with `contextEvidence=true`, so its answer carries the engine's own account of
    the methods the graph holds (`_dominance_rows`); taint with `trace=true`, so a flow carries its steps.
    Both are the question as asked, by the source's name, unless `function` names the subject as the graph
    holds it: `_joern` sends taint the name the dominance answer resolved (task 2.8: a setter beside its getter
    is `value1` in the graph, and `taint.sc` keeps only methods of the exact name it is sent). The key records
    the question as asked; the resolved name is a function of the keyed graph and of this package's code.

    Taint is also sent the calls that register a route (design.md Amendments 18 and 22): shared route facts from
    `TaintSpec.route_registrars`, plus producer-only registrars for this canonical source language. The query counts
    the parameters of a function the graph shows registered by one of them as sources, kind `route`, while
    `parameterSources` is off. Only this question carries them; `model/taint.request_params`, which the scan sends,
    does not, so the scan asks what it asked before.
    """
    taint = taint_params(taint_spec, function=asked.name if function is None else function, file=asked.path, trace=True)
    producer_registrars = load_route_registrars().get(language, ())
    route_registrars = tuple(sorted(set(taint_spec.route_registrars) | set(producer_registrars)))
    return {
        "dominance": {**dominance_params(dominance_spec, function=asked.name, file=asked.path), "contextEvidence": "true"},
        "taint": {**taint, "routeRegistrars": route_registrars},
    }
