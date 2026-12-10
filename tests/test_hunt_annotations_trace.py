"""The trace producer: the prover's traces as ordered text, or one cause from a closed list."""

import pytest
from hunt_annotations_fixtures import repository

from openultrasast.hunt import prover
from openultrasast.hunt.annotations import TRACE, TRACE_CAUSES, trace_producer
from openultrasast.hunt.producers import Context
from openultrasast.hunt.prover import Coverage, ProverResult
from openultrasast.semantic.obligations.facts import load_obligation_facts
from openultrasast.semantic.obligations.operations import find_operations

# design.md Amendment 21: the two phrases of the closed list no producer states, since each only says what the prover
# failed to find.
NEGATIVE = ("no entry recognised", "operation not recognised")


def _unbound_calls_at_lines(read, ctx, path, line):
    """The calls a row stating "call unresolved" rests on, found apart from the producer's matching: the one function
    of the prover's IR that starts and ends on the asked span's lines (none if two do, or if the prover read another
    body under its name), and each of its calls within those lines that is bound to no single target and whose name
    names a declaration, in the calling file's language family, holding an operation."""
    span = trace_producer._changed_function(path, line, ctx)
    if read is None or span is None or path not in read.irs:
        return []
    lines = (span.start, span.end)
    owners = [fn for fn in read.irs[path][0].functions if fn.name != "<module>" and (fn.start_line, fn.end_line) == lines]
    if len(owners) != 1 or read.functions.get((path, owners[0].name)) != owners[0]:
        return []
    owner = owners[0]
    return [
        (call.name, call.line)
        for call, target_set in prover._call_resolutions((path, owner.name), owner, read.bindings)
        if span.start <= call.line <= span.end
        and not prover._exact(target_set)
        and read.names_operation(prover._called_name(call, owner.calls), path)
    ]


def _every_statement(root, change):
    """The trace producer's statement for line 1 of every product file of the change's head and for every function in
    it, asked on the change and on one that touches every line of every product file: (path, line, statement, ok,
    bytes read, the calls a "call unresolved" rests on). The real prover answers, whatever the test replaced."""
    try:
        files = list(Context(root, change).product_files)
    except Exception:  # a tree the prover cannot list holds no row either
        return []
    every = {
        "base": change["base"],
        "head": change["head"],
        "files": [{"path": path, "head_lines": [[1, max(1, len((root / path).read_bytes().splitlines()))]]} for path in files],
    }
    rows = []
    reads = []
    real_unresolved = prover._unresolved_calls

    def keeping(touched, functions, operations, bindings, irs, by_name):
        reads.append(prover._Read(functions, operations, bindings, irs, by_name))
        return real_unresolved(touched, functions, operations, bindings, irs, by_name)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(trace_producer, "prove_change", prover.prove_change)
        patch.setattr(prover, "_unresolved_calls", keeping)
        for asked in (change, every):
            ctx = Context(root, asked)
            before = len(reads)
            # Line 1 first: the prover then sets the spans of every file it read, as on a driver's rows.
            asked_rows = [(path, 1, TRACE.compute(root, asked, path, 1, ctx)) for path in files]
            for path in files:
                try:
                    spans = [span for span in ctx.ranges(path) if span.kind == "function"]
                except Exception:  # an empty file has no function; its line 1 row is above
                    spans = []
                asked_rows.extend((path, span.start, TRACE.compute(root, asked, path, span.start, ctx)) for span in spans)
            read = reads[-1] if len(reads) > before else None
            for path, line, row in asked_rows:
                statement = row["feature.trace.trace"]
                calls = _unbound_calls_at_lines(read, ctx, path, line) if statement == "call unresolved" else None
                rows.append((path, line, statement, row["provenance.trace.ok"], row["provenance.trace.bytes_read"], calls))
    return rows


@pytest.fixture(autouse=True)
def _positive_statements_only(request):
    """Amendment 21 as a property of every fixture this file builds, and every fixture of test_hunt_prover.py, which
    imports this fixture: for every function of every file, the trace producer states neither negative phrase. Each
    fixture is recorded where the module's `repository` builds it, and read once the test is done. A row that states
    anything read source bytes; one that read none failed with a reason (the producer's own rule). A row that states
    "call unresolved" asks about a function whose own lines hold a call bound to no single target whose name names a
    declaration holding an operation, found by the function's lines and not by its name (the sixth review: a name
    put the statement on another function's row)."""
    built = []
    real = request.module.repository

    def recording(*args, **kwargs):
        made = real(*args, **kwargs)
        built.append(made)
        return made

    request.module.repository = recording
    try:
        yield
    finally:
        request.module.repository = real
    for root, change in built:
        rows = _every_statement(root, change)
        assert [row for row in rows if row[2] in NEGATIVE] == []
        assert [row for row in rows if row[3] and row[4] <= 0] == []
        assert [row for row in rows if row[2] == "call unresolved" and not row[5]] == []


ROUTE = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
}"""


HANDLER = """class X extends Descriptor<Thing> {
 public Object doCheckValue(@QueryParameter String value, @AncestorInPath Item item) {
  return 1;
 }
}"""


MIXED = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
 public Object run() { return lookupCredentials(); }
}"""


CALLEE = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  Object result = Helper.readSecret();
  return result;
 }
}"""


HELPER = "class Helper { public static Object readSecret() { return lookupCredentials(); } }"


# A route that calls nothing the facts list: reached, and no operation in it or its callees.
FLASK_PLAIN = """from flask import Flask

app = Flask(__name__)


@app.route("/hello")
def hello():
    return "hello"
"""


# A route whose one call names two declarations of `load`: the binding is incomplete, and both candidates hold an
# operation the route never reaches.
FLASK_SHARED_NAME = """from flask import Flask

app = Flask(__name__)

if FAST:
    def load(key):
        return Item.query.get(key)
else:
    def load(name):
        return Item.query.filter_by(name=name).first()


@app.route("/item/<key>")
def show(key):
    return load(key)
"""


# A line outside every function, in a file whose route is elsewhere: the prover counts `function_unavailable`.
FLASK_MODULE_LINE = """from flask import Flask

app = Flask(__name__)
LIMIT = 10


@app.route("/hello")
def hello():
    return "hello"
"""


# A class method is an anonymous span, so no function is selected; nothing in the change is a recognised entry.
TS_CLASS_METHOD = """import { join } from "path";

export class FlowStore {
  constructor(private dir: string) {}

  filePath(id: string): string {
    return join(this.dir, `${id}.yaml`);
  }
}
"""


GO_FUNCTION = "package main\n\nfunc handler(name string) string {\n\treturn name\n}\n"


C_FUNCTION = "int handler(int x) {\n  return x + 1;\n}\n"


def _stub_result(degradations):
    def stub(*args, **kwargs):
        return ProverResult((), Coverage({}, {}, 0, 0, 0, 0, 0, {}), tuple(degradations), ())

    return stub


def test_known_trace_yields_nonzero_bytes_with_provenance(tmp_path):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    traces = row["feature.trace.trace"]
    assert isinstance(traces, list) and len(traces) == 1
    assert len(traces[0].encode("utf-8")) > 0
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.reason"] is None
    assert row["provenance.trace.version"] == "2"
    assert row["provenance.trace.bytes_read"] > 0
    assert row["provenance.trace.runtime_seconds"] >= 0


def test_trace_text_is_ordered_and_complete(tmp_path):
    root, change = repository(tmp_path, HANDLER, lines=[[2, 4]])
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    (text,) = row["feature.trace.trace"]
    lines = text.splitlines()
    assert "entry route boundary http_request access unknown" in lines
    assert "parameter value" in lines
    assert "parameter item" in lines
    assert "hop 1 doCheckValue call line none" in lines
    assert "operation privileged_action stapler-handler line 2" in lines
    assert "  argument value origin request_input" in lines
    assert "  argument item origin request_input" in lines
    assert "requires path_guard" in lines
    assert "dominating none" in lines
    assert "missing path_guard" in lines
    positions = [
        lines.index("entry route boundary http_request access unknown"),
        lines.index("parameter value"),
        lines.index("hop 1 doCheckValue call line none"),
        lines.index("operation privileged_action stapler-handler line 2"),
        lines.index("requires path_guard"),
        lines.index("dominating none"),
        lines.index("missing path_guard"),
    ]
    assert positions == sorted(positions)


def test_guards_before_the_call_are_rendered(tmp_path):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    (text,) = row["feature.trace.trace"]
    lines = text.splitlines()
    assert "hop 1 doTestConnection call line none" in lines
    assert "  guard path_guard scope statement line 3 relation all_paths effect throws" in lines
    assert "operation protected_read jenkins-credentials-read line 4" in lines
    assert "  argument Thing.class origin unknown" in lines
    assert "requires path_guard, ownership_check, identity_constraint" in lines
    assert "dominating path_guard" in lines
    assert "missing none" in lines


def test_operation_or_hop_in_the_changed_function_selects_the_trace(tmp_path):
    root, change = repository(tmp_path, CALLEE, extra={"Helper.java": HELPER}, lines=[[2, 6]])
    ctx = Context(root, change)
    caller = TRACE.compute(root, change, "Fixture.java", 2, ctx)
    (text,) = caller["feature.trace.trace"]
    lines = text.splitlines()
    assert "hop 1 doTestConnection call line 4" in lines
    assert "hop 2 readSecret call line none" in lines
    assert any(line.startswith("operation protected_read ") for line in lines)
    callee = TRACE.compute(root, change, "Helper.java", 1, ctx)
    assert callee["feature.trace.trace"] == caller["feature.trace.trace"]


def test_unrecognised_function_is_to_be_read(tmp_path):
    root, change = repository(tmp_path, MIXED, lines=[[2, 5]])
    ctx = Context(root, change)
    route = TRACE.compute(root, change, "Fixture.java", 2, ctx)
    assert isinstance(route["feature.trace.trace"], list) and route["feature.trace.trace"]
    plain = TRACE.compute(root, change, "Fixture.java", 5, ctx)
    # The prover counts `run` as "unreached": no entry it recognised reaches it. That is what it failed to find, not a
    # fact about `run` (design.md Amendment 21).
    assert trace_producer._prover_result(root, change, ctx).coverage.unchecked_by_reason == {"unreached": 1}
    assert plain["feature.trace.trace"] == "to be read"
    assert plain["provenance.trace.ok"] is True
    assert plain["provenance.trace.bytes_read"] > 0


def _row(root, change, path, line):
    ctx = Context(root, change)
    row = TRACE.compute(root, change, path, line, ctx)
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.bytes_read"] > 0
    return row, trace_producer._prover_result(root, change, ctx)


def test_function_in_a_file_without_an_entry_is_to_be_read(tmp_path):
    exposed = "class X extends Descriptor<Thing> { public void doTest() {} }"
    root, change = repository(tmp_path, "class Plain { public Object run() { return lookupCredentials(); } }", {"Exposed.java": exposed})
    row, result = _row(root, change, "Fixture.java", 1)
    assert result.coverage.entry_points == 1
    assert result.coverage.unchecked_by_reason == {"framework_unrecognised": 1}
    assert row["feature.trace.trace"] == "to be read"


def test_reached_function_without_operation_is_to_be_read(tmp_path):
    root, change = repository(tmp_path, FLASK_PLAIN, name="app.py")
    row, result = _row(root, change, "app.py", 7)
    assert result.coverage.reached == 1 and not result.traces
    assert row["feature.trace.trace"] == "to be read"


def test_call_bound_to_no_single_target_states_call_unresolved(tmp_path):
    root, change = repository(tmp_path, FLASK_SHARED_NAME, name="app.py", lines=[[13, 15]])
    row, result = _row(root, change, "app.py", 14)
    assert result.coverage.reached == 1 and not result.traces
    assert result.coverage.resolution_counts["incomplete_calls"] == 1
    assert row["feature.trace.trace"] == "call unresolved"


# openniw's shape (book example openniw-jobs-0fc947): a route calls a module alias, `jobs_service.get(...)`, and the
# function of that name in another file reads a row. No method is named `get`, so the call binds to nothing
# (`resolution:no_candidate`) and the prover never follows it. openniw reads with asyncpg's `fetchrow`, which the
# prover's facts do not list; `execute` is listed, and stands in for it here.
JOBS_ROUTER = """from fastapi import APIRouter

from ..services import jobs as jobs_service

router = APIRouter(prefix="/api/jobs")


@router.get("/{job_id}")
async def get_job(job_id: str) -> dict:
    job = await jobs_service.get(job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    return {"id": str(job["id"])}
"""


JOBS_SERVICE = """from .. import db


async def get(job_id: str) -> dict | None:
    row = await db.execute("select * from jobs where id=$1", job_id)
    return dict(row) if row else None
"""


ROUTER_PATH = "backend/app/routers/jobs.py"
SERVICE_PATH = "backend/app/services/jobs.py"


def _jobs(tmp_path, service):
    (tmp_path / ROUTER_PATH).parent.mkdir(parents=True)
    return repository(tmp_path, JOBS_ROUTER, extra={SERVICE_PATH: service}, name=ROUTER_PATH, lines=[[9, 14]])


def test_unbound_call_to_a_declaration_holding_an_operation_states_call_unresolved(tmp_path):
    root, change = _jobs(tmp_path, JOBS_SERVICE)
    row, result = _row(root, change, ROUTER_PATH, 9)
    assert result.coverage.reached == 1 and not result.traces
    assert result.coverage.resolution_counts["unresolved_calls"] >= 1
    located = {"path": ROUTER_PATH, "function": "get_job", "reason": "call_unresolved", "start_line": 9, "end_line": 13}
    assert located in result.location_reasons
    assert row["feature.trace.trace"] == "call unresolved"


def test_unbound_call_whose_name_holds_no_operation_stays_to_be_read(tmp_path):
    # Every declaration named `get` was read and none holds an operation, but the call is bound to nothing: an alias
    # could name a function of another name, so no negative is concluded from the name (design.md Amendment 20).
    # Unlike `get_job` above, the only change is the callee's body.
    root, change = _jobs(tmp_path, JOBS_SERVICE.replace('await db.execute("select * from jobs where id=$1", job_id)', "CACHE[job_id]"))
    row, result = _row(root, change, ROUTER_PATH, 9)
    assert result.coverage.reached == 1 and not result.traces
    assert not any(record["function"] == "get_job" for record in result.location_reasons)
    assert row["feature.trace.trace"] == "to be read"


def test_unbound_call_to_a_declaration_the_prover_could_not_read_stays_to_be_read(tmp_path):
    # The file declaring `get` does not parse: whether `get` holds an operation is unknown, so no cause is stated.
    broken = JOBS_SERVICE.replace("return dict(row) if row else None", "return dict(row if row else None")
    root, change = _jobs(tmp_path, broken)
    row, result = _row(root, change, ROUTER_PATH, 9)
    assert result.coverage.unchecked_by_reason.get("parse_failed") == 1
    assert not any(record["function"] == "get_job" for record in result.location_reasons)
    assert row["feature.trace.trace"] == "to be read"


def _stub_reasons(records):
    def stub(*args, **kwargs):
        return ProverResult((), Coverage({}, {}, 1, 1, 0, 0, 0, {}), (), (), location_reasons=tuple(records))

    return stub


def _located(reason, function="doTestConnection", lines=(2, 5)):
    """A record of the prover for Fixture.java: for the whole file (`function` None), or for the function on `lines`
    (ROUTE's `doTestConnection` starts on line 2 and ends on line 5)."""
    if function is None:
        return {"path": "Fixture.java", "function": None, "reason": reason}
    return {"path": "Fixture.java", "function": function, "reason": reason, "start_line": lines[0], "end_line": lines[1]}


# Positive facts only (design.md Amendment 21): the prover's failure on the file, then a call it could not bind, else
# "to be read". The reasons of what the prover merely failed to find, and those with no statement, state nothing.
FAILED_TO_FIND = ["no_operation", "unreached", "framework_unrecognised"]
NO_STATEMENT = ["parse_failed", "function_unavailable", "excluded_dir", "RuntimeError"]


@pytest.mark.parametrize(
    "records,cause",
    [
        ([_located("call_unresolved"), _located("language_unsupported", None)], "language not supported"),
        ([_located("call_unresolved"), _located("no_facts", None)], "language not supported"),
        ([*map(_located, FAILED_TO_FIND), _located("call_unresolved"), _located("no_facts", None)], "language not supported"),
        ([*map(_located, FAILED_TO_FIND), _located("call_unresolved")], "call unresolved"),
        ([*map(_located, FAILED_TO_FIND), *(_located(reason, None) for reason in NO_STATEMENT)], "to be read"),
        ([*(_located(reason, None) for reason in FAILED_TO_FIND)], "to be read"),
    ],
)
def test_an_instrument_failure_on_the_file_comes_before_call_unresolved(tmp_path, monkeypatch, records, cause):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    for ordered in (records, records[::-1]):
        monkeypatch.setattr(trace_producer, "prove_change", _stub_reasons(ordered))
        row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
        assert row["feature.trace.trace"] == cause


def test_a_change_with_no_recognised_entry_states_nothing_of_it(tmp_path, monkeypatch):
    # Before Amendment 21 a change with no recognised entry at all stated "no entry recognised" for every row.
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    nothing = ProverResult((), Coverage({}, {}, 0, 0, 1, 0, 0, {"framework_unrecognised": 1}), (), ())
    monkeypatch.setattr(trace_producer, "prove_change", lambda *args, **kwargs: nothing)
    for line in (1, 2):
        assert TRACE.compute(root, change, "Fixture.java", line, Context(root, change))["feature.trace.trace"] == "to be read"


def _traced(records):
    """A stubbed prover with one trace through the asked function of Fixture.java, and the given located reasons."""
    trace = {"hops": [{"function": "doTestConnection", "call_line": None, "guards_before_call": []}], "operation_line": 4}

    def stub(*args, **kwargs):
        coverage = Coverage({}, {}, 1, 1, 0, 1, 0, {})
        return ProverResult((), coverage, (), (trace,), trace_nodes=((("Fixture.java", 2, 5),),), location_reasons=tuple(records))

    return stub


def test_a_trace_comes_before_every_cause(tmp_path, monkeypatch):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    records = [_located("call_unresolved"), _located("language_unsupported", None), *map(_located, FAILED_TO_FIND)]
    monkeypatch.setattr(trace_producer, "prove_change", _traced(records))
    (text,) = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))["feature.trace.trace"]
    assert "hop 1 doTestConnection call line none" in text.splitlines()


@pytest.mark.parametrize(
    "nodes,statement",
    [
        # A result built by hand without nodes is matched by name and line alone, as before task 4.4.
        ((), 1),
        # With nodes, a hop matches only by its own node; a hop without one is no hop of the asked function.
        (((("Fixture.java", 2, 5),),), 1),
        (((("Other.java", 2, 5),),), "to be read"),
        (((),), "to be read"),
    ],
)
def test_a_trace_is_matched_by_its_nodes_when_it_has_them(tmp_path, monkeypatch, nodes, statement):
    trace = {"hops": [{"function": "doTestConnection", "call_line": None, "guards_before_call": []}], "operation_line": 4}
    result = ProverResult((), Coverage({}, {}, 1, 1, 0, 1, 0, {}), (), (trace,), trace_nodes=nodes)
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    monkeypatch.setattr(trace_producer, "prove_change", lambda *args, **kwargs: result)
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["provenance.trace.ok"] is True
    got = row["feature.trace.trace"]
    assert (got if isinstance(got, str) else len(got)) == statement


def test_a_trace_node_matches_only_the_hop_at_the_same_index(tmp_path, monkeypatch):
    # The asked node belongs to hop 1, whose call is outside the asked span. Hop 2's operation is inside the span but
    # its node belongs to another file. Looking for the asked node anywhere in the trace would join those two facts.
    other = ROUTE.replace("class X ", "class Y ")
    root, change = repository(tmp_path, ROUTE, extra={"Other.java": other}, lines=[[2, 5]])
    trace = {
        "hops": [
            {"function": "doTestConnection", "call_line": 10, "guards_before_call": []},
            {"function": "doTestConnection", "call_line": None, "guards_before_call": []},
        ],
        "operation_line": 4,
    }
    result = ProverResult(
        (),
        Coverage({}, {}, 1, 1, 0, 1, 0, {}),
        (),
        (trace,),
        trace_nodes=((("Fixture.java", 2, 5), ("Other.java", 2, 5)),),
    )
    monkeypatch.setattr(trace_producer, "prove_change", lambda *args, **kwargs: result)
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == "to be read"


@pytest.mark.parametrize(
    "record,statement",
    [
        # Another function of the file: other lines.
        (_located("call_unresolved", "run", (6, 8)), "to be read"),
        # A record that names the function and not its lines identifies nothing.
        ({"path": "Fixture.java", "function": "run", "reason": "call_unresolved"}, "to be read"),
        ({"path": "Fixture.java", "function": "doTestConnection", "reason": "call_unresolved"}, "to be read"),
        # Only the asked function's own first and last line: neither one of them, nor lines inside or around them.
        (_located("call_unresolved", "doTestConnection", (2, 4)), "to be read"),
        (_located("call_unresolved", "doTestConnection", (3, 5)), "to be read"),
        (_located("call_unresolved", "doTestConnection", (3, 4)), "to be read"),
        (_located("call_unresolved", "doTestConnection", (1, 6)), "to be read"),
        (_located("call_unresolved", "doTestConnection", (1, 5)), "to be read"),
        (_located("call_unresolved", "doTestConnection", (2, 6)), "to be read"),
        # The lines name the function; the name is the parser's, which a row's need not be, and is not compared.
        (_located("call_unresolved", "run", (2, 5)), "call unresolved"),
    ],
    ids=["other-lines", "name-only", "own-name-only", "end-1", "start+1", "inside", "around", "start-1", "end+1", "lines"],
)
def test_reason_of_another_function_of_the_file_is_not_taken(tmp_path, monkeypatch, record, statement):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    monkeypatch.setattr(trace_producer, "prove_change", _stub_reasons([record]))
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == statement


def test_reason_of_a_namesake_in_another_file_is_not_taken(tmp_path, monkeypatch):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    located = [{**_located("call_unresolved"), "path": "Other.java"}]
    monkeypatch.setattr(trace_producer, "prove_change", _stub_reasons(located))
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == "to be read"


@pytest.mark.parametrize(
    "name,text,reason",
    [("main.go", GO_FUNCTION, "language_unsupported"), ("main.c", C_FUNCTION, "no_facts")],
)
def test_file_the_prover_cannot_check_states_language_not_supported(tmp_path, name, text, reason):
    root, change = repository(tmp_path, text, name=name)
    row, result = _row(root, change, name, 3 if name == "main.go" else 1)
    assert result.coverage.unchecked_by_reason == {reason: 1}
    assert result.location_reasons == ({"path": name, "function": None, "reason": reason},)
    assert row["feature.trace.trace"] == "language not supported"


def test_no_function_and_no_entry_in_the_change_is_to_be_read(tmp_path):
    root, change = repository(tmp_path, TS_CLASS_METHOD, name="store.ts", lines=[[6, 8]])
    row, result = _row(root, change, "store.ts", 6)
    assert trace_producer._changed_function("store.ts", 6, Context(root, change)) is None
    assert result.coverage.entry_points == 0
    assert row["feature.trace.trace"] == "to be read"


def test_reason_with_no_statement_stays_to_be_read(tmp_path):
    root, change = repository(tmp_path, FLASK_MODULE_LINE, name="app.py", lines=[[4, 4]])
    row, result = _row(root, change, "app.py", 4)
    assert result.coverage.unchecked_by_reason == {"function_unavailable": 1}
    assert row["feature.trace.trace"] == "to be read"


def test_namesake_in_another_file_is_not_kept(tmp_path):
    other = ROUTE.replace("class X ", "class Y ")
    root, change = repository(tmp_path, ROUTE, extra={"Other.java": other}, lines=[[2, 5]])
    change["files"].append({"path": "Other.java", "head_lines": [[2, 5]]})
    row, result = _row(root, change, "Fixture.java", 2)
    # Both files hold `doTestConnection` with its operation at line 4: name and line alone would keep both.
    assert len(result.traces) == 2
    assert sorted(nodes[-1] for nodes in result.trace_nodes) == [("Fixture.java", 2, 5), ("Other.java", 2, 5)]
    (text,) = row["feature.trace.trace"]
    assert "operation protected_read jenkins-credentials-read line 4" in text.splitlines()


NESTED_DECLARATOR_DIRECT = """export async function loader({ params }) {
  return load(params.id);
}
exports.load = function realName(id) {
  const rows = [];
  function load(x) {
    return db.query('select 1', x);
  }
  return rows;
};
"""


def test_trace_hop_span_does_not_land_on_an_enclosing_declarator(tmp_path):
    (tmp_path / "app/routes").mkdir(parents=True)
    path = "app/routes/items.js"
    root, change = repository(tmp_path, NESTED_DECLARATOR_DIRECT, name=path)
    ctx = Context(root, change)
    loader = TRACE.compute(root, change, path, 1, ctx)["feature.trace.trace"]
    enclosing = TRACE.compute(root, change, path, 4, ctx)["feature.trace.trace"]
    nested = TRACE.compute(root, change, path, 6, ctx)["feature.trace.trace"]
    assert isinstance(loader, list) and len(loader) == 1
    assert enclosing == "to be read"
    assert isinstance(nested, list) and len(nested) == 1


Q06_JAVA_FIXTURE = """class X extends Descriptor<Thing> {
 public Object other() {
  return new Object() {
   public Object doTestConnection(int a) {
    return a;
   }
  };
 }
 public Object doTestConnection() {
  return Store.doTestConnection(1);
 }
}
"""
Q06_JAVA_STORE = """class Store {
 static Object doTestConnection(int x) {
  int a = x;
  int b = a;
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
}
"""


def test_operation_hop_in_another_file_does_not_match_a_nested_namesake(tmp_path):
    root, change = repository(tmp_path, Q06_JAVA_FIXTURE, {"Store.java": Q06_JAVA_STORE})
    ctx = Context(root, change)
    outer = TRACE.compute(root, change, "Fixture.java", 9, ctx)["feature.trace.trace"]
    nested = TRACE.compute(root, change, "Fixture.java", 4, ctx)["feature.trace.trace"]
    store = TRACE.compute(root, change, "Store.java", 2, ctx)["feature.trace.trace"]
    assert outer == nested == "to be read"
    assert isinstance(store, list) and len(store) == 1


Q02_NESTED_SAME_LINES = """const { getRow } = require('./b');
const h0 = () => {
  return 0;
};
export const g = (x) => { return function wrap2(req) {
  return getRow(req.id);
}};
const h = () => {
  return 1;
};
module.exports = { g, h, h0 };
"""
Q02_GET_ROW = """function getRow(id) {
  return db.query('select 1', id);
}
module.exports = { getRow };
"""


def test_same_line_outer_and_inner_functions_locate_no_reason(tmp_path):
    (tmp_path / "app").mkdir()
    root, change = repository(tmp_path, Q02_NESTED_SAME_LINES, {"app/b.js": Q02_GET_ROW}, name="app/a.js")
    row, result = _row(root, change, "app/a.js", 5)
    assert row["feature.trace.trace"] == "to be read"
    assert not [record for record in result.location_reasons if record["path"] == "app/a.js"]


@pytest.mark.parametrize(
    "reason,cause",
    [
        ("language_unsupported", "language not supported"),
        ("no_facts", "language not supported"),
        # What the prover failed to find states nothing (design.md Amendment 21; was "no entry recognised").
        ("framework_unrecognised", "to be read"),
    ],
)
def test_causes_are_taken_from_location_degradations(tmp_path, monkeypatch, reason, cause):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    monkeypatch.setattr(trace_producer, "prove_change", _stub_result(({"path": "Fixture.java", "reason": reason},)))
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == cause
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.bytes_read"] > 0


def test_cause_of_another_location_is_not_taken(tmp_path, monkeypatch):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    degradation = {"path": "Other.java", "reason": "language_unsupported"}
    monkeypatch.setattr(trace_producer, "prove_change", _stub_result((degradation,)))
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == "to be read"
    assert row["provenance.trace.ok"] is True


def test_zero_source_bytes_marks_the_annotation_failed(tmp_path):
    root, change = repository(tmp_path, "", lines=[[1, 1]], name="Empty.java")
    row = TRACE.compute(root, change, "Empty.java", 1, Context(root, change))
    assert row["provenance.trace.ok"] is False
    assert row["provenance.trace.reason"] == "empty_source"
    assert row["provenance.trace.bytes_read"] == 0
    assert row["feature.trace.trace"] is None


def test_prove_change_runs_once_per_change(tmp_path, monkeypatch):
    root, change = repository(tmp_path, MIXED, lines=[[2, 5]])
    real = trace_producer.prove_change
    calls = []

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(trace_producer, "prove_change", counting)
    ctx = Context(root, change)
    first = TRACE.compute(root, change, "Fixture.java", 2, ctx)
    second = TRACE.compute(root, change, "Fixture.java", 5, ctx)
    assert calls == [1]
    assert isinstance(first["feature.trace.trace"], list)
    assert second["feature.trace.trace"] == "to be read"


def test_revision_coordinates_still_prove(tmp_path):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    coordinates = {key: change[key] for key in ("base", "head")}
    row = TRACE.compute(root, coordinates, "Fixture.java", 2, Context(root, coordinates))
    assert isinstance(row["feature.trace.trace"], list) and row["feature.trace.trace"]
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.bytes_read"] > 0


def test_closed_cause_list_matches_the_design():
    assert TRACE_CAUSES == ("no entry recognised", "operation not recognised", "call unresolved", "language not supported")


# ---- design.md Amendment 21: the shapes five reviews of task 4.4 (c) found, and what each row reads ----
#
# A row without a trace reads "call unresolved" when a call of the function is bound to no single target and a
# declaration of the called name, in the calling file's language family, holds an operation; otherwise "to be read".
# No row states "operation not recognised" or "no entry recognised".


def _routed(imports, body):
    head = f'from fastapi import APIRouter\n\n{imports}\n\nrouter = APIRouter(prefix="/api/jobs")\n\n\n'
    return head + f'@router.get("/{{job_id}}")\nasync def get_job(job_id: str) -> dict:\n    {body}\n'


GET_READS = "async def get(job_id):\n    return await db.execute('select 1', job_id)\n"
TORNADO_TWO = """import tornado.web

from . import repo


class JobHandler(tornado.web.RequestHandler):
    def get(self, job_id):
        return repo.load(job_id)


class PingHandler(tornado.web.RequestHandler):
    def get(self):
        return self.write("pong")
"""
TORNADO_TWO_REVERSED = """import tornado.web

from . import repo


class PingHandler(tornado.web.RequestHandler):
    def get(self):
        return self.write("pong")


class JobHandler(tornado.web.RequestHandler):
    def get(self, job_id):
        return repo.load(job_id)
"""
TORNADO_INHERITED = """import tornado.web

from .base import BaseHandler


class JobHandler(BaseHandler):
    def get(self, job_id):
        return self.load(job_id)
"""
TORNADO_BASE = (
    "import tornado.web\n\n\nclass BaseHandler(tornado.web.RequestHandler):\n"
    "    def load(self, job_id):\n        return db.execute('select 1', job_id)\n"
)
REPO_LOAD = "def load(job_id):\n    return db.execute('select 1', job_id)\n"
NESTED = _routed("", "def inner(k):\n        return db.execute('select 1', k)\n    return inner(job_id)")
DECORATED_HELPER = (
    _routed("import functools", "return await cached(job_id)")
    + "\n\n@functools.lru_cache\ndef cached(job_id):\n    return db.execute('select 1', job_id)\n"
)
TS_GET_ROW = "export function getRow(id) {\n  return db.query('select 1', id);\n}\n"
JS_GET_ROW = "function getRow(id) {\n  return db.query('select 1', id);\n}\nmodule.exports = { getRow };\n"
TS_ARROW_ROW = "export const getRow = async (id: string) => {\n  return db.query('select 1', id);\n};\n"
LARAVEL_ROUTE = "<?php Route::post('/items', [Editor::class, 'store']);"
JAVA_FIRST = "class First { public Object fetch(int x) { return lookupCredentials(); } }"
JAVA_SECOND = "class Second { public Object fetch(int x) { return 1; } }"


def _loader(head, body):
    return f"{head}\n\nexport async function loader({{ params }}) {{\n  {body}\n}}\n"


def _store(body):
    return f"<?php class Editor extends Controller {{ public function store($id) {{ {body} }} }}"


def _overloads(first, second):
    one, two = (f" public Object doSubmit({params}) {{\n  {body}\n }}\n" for params, body in (first, second))
    return f"class X extends Descriptor<Thing> {{\n{one}{two}}}"


ROUTER = "routers/jobs.py"
ITEMS_TS = "app/routes/items.ts"
ITEMS_JS = "app/routes/items.js"
PY = ([[8, 10]], 9)
REMIX = ([[3, 5]], 4)

# name: (changed path, files, (touched lines, asked line), statement or number of traces, evidence of a "call
# unresolved": the called name, the file of a declaration of that name, and the operation's call in it). The 33 shapes
# of the fourth review. Each statement that changed under Amendment 20 says what it read before; "tornado-inherited"
# read "no entry recognised" until Amendment 21.
REVIEWED = {
    # Python import alias: `fetch` names no declaration (was "operation not recognised").
    "py-import-alias": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import get as fetch", "return await fetch(job_id)"), "services/jobs.py": GET_READS},
        PY,
        "to be read",
        None,
    ),
    "py-import-alias-load": (
        ROUTER,
        {
            ROUTER: _routed("from ..services.jobs import load_job as fetch", "return await fetch(job_id)"),
            "services/jobs.py": GET_READS.replace("get", "load_job"),
        },
        PY,
        "to be read",
        None,
    ),
    # The aliased function truly holds no operation; the prover still cannot know (was "operation not recognised").
    "py-import-alias-keeps": (
        ROUTER,
        {
            ROUTER: _routed("from ..services.jobs import get as fetch", "return await fetch(job_id)"),
            "services/jobs.py": "def get(job_id):\n    return job_id\n",
        },
        PY,
        "to be read",
        None,
    ),
    "py-import-plain": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import get", "return await get(job_id)"), "services/jobs.py": GET_READS},
        PY,
        1,
        None,
    ),
    "py-import-plain-load": (
        ROUTER,
        {
            ROUTER: _routed("from ..services.jobs import load_job", "return await load_job(job_id)"),
            "services/jobs.py": GET_READS.replace("get", "load_job"),
        },
        PY,
        "call unresolved",
        ("load_job", "services/jobs.py", "db.execute("),
    ),
    "py-module-alias": (
        ROUTER,
        {ROUTER: _routed("from ..services import jobs as js", "return await js.get(job_id)"), "services/jobs.py": GET_READS},
        PY,
        "call unresolved",
        ("get", "services/jobs.py", "db.execute("),
    ),
    "py-class-attr": (
        ROUTER,
        {
            ROUTER: _routed("from ..services.jobs import Repo", "return await Repo.get(job_id)"),
            "services/jobs.py": "class Repo:\n    @staticmethod\n    async def get(job_id):\n"
            "        return await db.execute('select 1', job_id)\n",
        },
        PY,
        "call unresolved",
        ("get", "services/jobs.py", "db.execute("),
    ),
    "py-nested-def": (ROUTER, {ROUTER: NESTED}, ([[8, 12]], 9), 1, None),
    "py-decorated-helper": (ROUTER, {ROUTER: DECORATED_HELPER}, PY, 1, None),
    # A function held in a name: `get_row` is no declaration (was "operation not recognised").
    "py-lambda": (
        ROUTER,
        {
            ROUTER: _routed("from ..services.jobs import get_row", "return await get_row(job_id)"),
            "services/jobs.py": "get_row = lambda job_id: db.execute('select 1', job_id)\n",
        },
        PY,
        "to be read",
        None,
    ),
    # A Python constructor is a call bound to nothing; `Loader` names no function (was "operation not recognised").
    "py-constructor": (
        ROUTER,
        {
            ROUTER: _routed("from ..services.jobs import Loader", "return Loader(job_id).rows"),
            "services/jobs.py": "class Loader:\n    def __init__(self, job_id):\n        self.rows = db.execute('select 1', job_id)\n",
        },
        PY,
        "to be read",
        None,
    ),
    # Two functions named `get_job` in one file: the prover reads one, either may be asked (was "operation not recognised").
    "py-fastapi-duplicate-name": (
        ROUTER,
        {
            ROUTER: _routed("from ..services import jobs as js", "return await js.get(job_id)")
            + "\n\n@router.get('/ping')\nasync def get_job() -> dict:\n    return {'ok': True}\n",
            "services/jobs.py": GET_READS,
        },
        PY,
        "to be read",
        None,
    ),
    # A Python call whose only namesake holding an operation is TypeScript's (was "call unresolved").
    "cross-language-namesake": (
        ROUTER,
        {
            ROUTER: _routed("from ..services import jobs as js", "return await js.get(job_id)"),
            "services/jobs.py": "def get(job_id):\n    return job_id\n",
            "web/api.ts": "export function get(id: string) {\n  return db.query('select 1', id);\n}\n",
        },
        PY,
        "to be read",
        None,
    ),
    # The same without the TypeScript file (was "operation not recognised").
    "cross-language-control": (
        ROUTER,
        {
            ROUTER: _routed("from ..services import jobs as js", "return await js.get(job_id)"),
            "services/jobs.py": "def get(job_id):\n    return job_id\n",
        },
        PY,
        "to be read",
        None,
    ),
    # A hop whose parser name another function of its file shares identifies neither function.
    "tornado-two-same-name": (
        "app/handlers.py",
        {"app/handlers.py": TORNADO_TWO, "app/repo.py": REPO_LOAD},
        ([[7, 8]], 8),
        "to be read",
        None,
    ),
    "tornado-two-same-name-reversed": (
        "app/handlers.py",
        {"app/handlers.py": TORNADO_TWO_REVERSED, "app/repo.py": REPO_LOAD},
        ([[11, 13]], 13),
        "to be read",
        None,
    ),
    "tornado-inherited": (
        "app/handlers.py",
        {"app/handlers.py": TORNADO_INHERITED, "app/base.py": TORNADO_BASE},
        ([[7, 8]], 8),
        "call unresolved",
        ("load", "app/base.py", "db.execute("),
    ),
    # TypeScript named import alias, default import, JavaScript destructured rename (each was "operation not recognised").
    "remix-import-alias": (
        ITEMS_TS,
        {ITEMS_TS: _loader('import { getRow as fetchRow } from "../jobs";', "return fetchRow(params.id);"), "app/jobs.ts": TS_GET_ROW},
        REMIX,
        "to be read",
        None,
    ),
    "remix-default-import": (
        ITEMS_TS,
        {
            ITEMS_TS: _loader('import fetchRow from "../jobs";', "return fetchRow(params.id);"),
            "app/jobs.ts": TS_GET_ROW.replace("export function", "export default function"),
        },
        REMIX,
        "to be read",
        None,
    ),
    "remix-destructured-rename": (
        ITEMS_JS,
        {ITEMS_JS: _loader('const { getRow: fetchRow } = require("../jobs");', "return fetchRow(params.id);"), "app/jobs.js": JS_GET_ROW},
        REMIX,
        "to be read",
        None,
    ),
    "remix-import-plain": (
        ITEMS_TS,
        {ITEMS_TS: _loader('import { getRow } from "../jobs";', "return getRow(params.id);"), "app/jobs.ts": TS_GET_ROW},
        REMIX,
        "call unresolved",
        ("getRow", "app/jobs.ts", "db.query("),
    ),
    "remix-destructured-require": (
        ITEMS_JS,
        {ITEMS_JS: _loader('const { getRow } = require("../jobs");', "return getRow(params.id);"), "app/jobs.js": JS_GET_ROW},
        REMIX,
        "call unresolved",
        ("getRow", "app/jobs.js", "db.query("),
    ),
    # A function held in a constant: the IR maps the arrow as an anonymous function (each was "operation not recognised").
    "remix-const-arrow": (
        ITEMS_TS,
        {ITEMS_TS: _loader('import { getRow } from "../jobs";', "return getRow(params.id);"), "app/jobs.ts": TS_ARROW_ROW},
        REMIX,
        "to be read",
        None,
    ),
    "remix-const-arrow-member": (
        ITEMS_TS,
        {ITEMS_TS: _loader('import * as jobs from "../jobs";', "return jobs.getRow(params.id);"), "app/jobs.ts": TS_ARROW_ROW},
        REMIX,
        "to be read",
        None,
    ),
    "remix-function-decl-control": (
        ITEMS_TS,
        {
            ITEMS_TS: _loader('import * as jobs from "../jobs";', "return jobs.getRow(params.id);"),
            "app/jobs.ts": TS_GET_ROW.replace("export function", "export async function").replace("(id)", "(id: string)"),
        },
        REMIX,
        "call unresolved",
        ("getRow", "app/jobs.ts", "db.query("),
    ),
    # `new Loader()` is a call the IR lists in no function (was "operation not recognised").
    "remix-new-constructor": (
        ITEMS_TS,
        {
            ITEMS_TS: _loader('import { Loader } from "../jobs";', "return new Loader(params.id).rows;"),
            "app/jobs.ts": "export class Loader {\n  rows: unknown;\n  constructor(id: string) {\n"
            "    this.rows = db.query('select 1', id);\n  }\n}\n",
        },
        REMIX,
        "to be read",
        None,
    ),
    # `get` is declared as a function without an operation and as a class method the IR maps as anonymous.
    "js-mixed-mapped-unmapped": (
        ITEMS_TS,
        {
            ITEMS_TS: _loader('import { api } from "../api";', "return api.get(params.id);"),
            "app/util.ts": "export function get(id: string) {\n  return id;\n}\n",
            "app/api.ts": "export class Api {\n  get(id: string) {\n    return db.query('select 1', id);\n  }\n}\n"
            "export const api = new Api();\n",
        },
        REMIX,
        "to be read",
        None,
    ),
    "laravel-static": (
        "Editor.php",
        {
            "Editor.php": _store("return Store::load($id);"),
            "routes/web.php": LARAVEL_ROUTE,
            "Store.php": "<?php class Store { public static function load($id) { Product::save(); } }",
        },
        ([[1, 1]], 1),
        1,
        None,
    ),
    # PHP `use function ... as persist`: `persist` names no declaration (was "operation not recognised").
    "laravel-use-function-alias": (
        "Editor.php",
        {
            "Editor.php": "<?php\nuse function App\\Helpers\\saveAll as persist;\n" + _store("return persist($id);")[6:],
            "routes/web.php": LARAVEL_ROUTE,
            "helpers.php": "<?php namespace App\\Helpers; function saveAll($id) { Product::save(); }",
        },
        ([[3, 3]], 3),
        "to be read",
        None,
    ),
    "php-case-twins": (
        "Editor.php",
        {
            "Editor.php": _store("return $this->repo->getJob($id);"),
            "routes/web.php": LARAVEL_ROUTE,
            "Store.php": "<?php class Store { public function getJob($id) { Product::save(); } }",
            "helpers.php": "<?php function getjob($id) { return 1; }",
        },
        ([[1, 1]], 1),
        1,
        None,
    ),
    # Arity narrows two `load` to one candidate, still no exact binding; the other `load` saves.
    "php-arity-narrowed": (
        "Editor.php",
        {
            "Editor.php": _store("return $this->repo->load($id);"),
            "routes/web.php": LARAVEL_ROUTE,
            "First.php": "<?php class First { public function load($id) { return 1; } }",
            "Second.php": "<?php class Second { public function load($id, $mode = null) { Product::save(); } }",
        },
        ([[1, 1]], 1),
        "call unresolved",
        ("load", "Second.php", "Product::save("),
    ),
    # Java overloads, the asked one first or last: the prover reads one `doSubmit` (were "operation not recognised"
    # and "call unresolved", each about the other overload's body).
    "java-overload-first": (
        "Fixture.java",
        {
            "Fixture.java": _overloads(("", "return store.fetch(1);"), ("int a, int b", "return 1;")),
            "First.java": JAVA_FIRST,
            "Second.java": JAVA_SECOND,
        },
        ([[2, 4]], 3),
        "to be read",
        None,
    ),
    "java-overload-last": (
        "Fixture.java",
        {
            "Fixture.java": _overloads(("int a, int b", "return 1;"), ("", "return store.fetch(1);")),
            "First.java": JAVA_FIRST,
            "Second.java": JAVA_SECOND,
        },
        ([[2, 4]], 3),
        "to be read",
        None,
    ),
}


PHP_ROUTES = "<?php Route::post('/items', [Editor::class, 'store']);"
PHP_EDITOR = "<?php class Editor extends Controller { public function store($id) { return $this->svc->handle($id); } }"
PHP_BASE = (
    "<?php\nclass Base {\n  public function handle($id) {\n    return $this->load($id);\n  }\n"
    "  public function load($id) {\n    return null;\n  }\n}\n"
)
PHP_BASE_ABSTRACT = (
    "<?php\nabstract class Base {\n  public function handle($id) {\n    return $this->load($id);\n  }\n"
    "  abstract public function load($id);\n}\n"
)
PHP_SUB = "<?php\nclass Sub extends Base {\n  public function load($id) {\n    Product::save();\n  }\n}\n"
JAVA_ENTRY = "class X extends Descriptor<Thing> {\n public Object doSubmit() {\n  return svc.handle(1);\n }\n}"
JAVA_BASE = "abstract class Base {\n public Object handle(int x) {\n  return load(x);\n }\n protected abstract Object load(int x);\n}"
JAVA_BASE_CONCRETE = (
    "class Base {\n public Object handle(int x) {\n  return this.load(x);\n }\n protected Object load(int x) {\n  return null;\n }\n}"
)
JAVA_SUB = "class Sub extends Base {\n protected Object load(int x) {\n  return lookupCredentials();\n }\n}"
DECORATED = (
    "def audited(fn):\n    def wrapper(job_id):\n        db.execute('insert into audit values (?)', job_id)\n        return fn(job_id)\n"
    "    return wrapper\n\n\n@audited\ndef touch(job_id):\n    return job_id\n"
)
PROPERTY = (
    "class Job:\n    @property\n    def rows(self):\n        return db.execute('select 1', self.id)\n\n"
    "    def summary(self):\n        return self.rows\n"
)
PROPERTY_ONLY = PROPERTY.replace("    def summary(self):\n        return self.rows\n", "")
CALLBACK_NAMESAKE = (
    "def loader(job_id):\n    return job_id\n\n\ndef apply(job_id, loader):\n    return loader(job_id)\n\n\n"
    "def fetch(job_id):\n    return db.execute('select 1', job_id)\n"
)
CALLBACK_PLAIN = "def apply(job_id, fn):\n    return fn(job_id)\n\n\ndef fetch(job_id):\n    return db.execute('select 1', job_id)\n"
REASSIGNED = (
    "def _db_load(job_id):\n    return db.execute('select 1', job_id)\n\n\ndef load(job_id):\n    return job_id\n\n\nload = _db_load\n"
)
CONTEXT = (
    "class Tx:\n    def __enter__(self):\n        return db.execute('begin', 1)\n\n    def __exit__(self, *a):\n        return False\n\n"
    "    def run(self, job_id):\n        with self:\n            return job_id\n"
)
NESTED_TWICE = _routed("", "def helper(k):\n        return k\n    return helper(job_id)") + (
    "\n\n@router.get('/x')\nasync def other():\n    def helper():\n        return 1\n    return helper()\n"
)
TS_GETTER = "class Jobs {\n  get rows() {\n    return db.query('select 1');\n  }\n}\nexport const jobs = new Jobs();\n"
TS_GETTER_OP = (
    "class Jobs {\n  id = 1;\n  get rows() {\n    return db.query('select 1', this.id);\n  }\n}\nexport const jobs = new Jobs();\n"
)
TS_DECORATED_FN = (
    "function audited(fn) {\n  return function (id) {\n    db.query('insert into audit', id);\n    return fn(id);\n  };\n}\n"
    "function touchRaw(id) {\n  return id;\n}\nexport const touch = audited(touchRaw);\n"
)
TS_REASSIGN = (
    "function load(id) {\n  return id;\n}\nfunction dbLoad(id) {\n  return db.query('select 1', id);\n}\nload = dbLoad;\nexport { load };\n"
)
TS_PARAM_ARROW = (
    "export const loader = async ({ params }) => {\n  return pick(params.id);\n};\n\n"
    "function pick(loader) {\n  return [1].map(loader => loader);\n}\n"
)
TORNADO_HELPER = """import tornado.web


def load_job(job_id):
    return job_id


class JobHandler(tornado.web.RequestHandler):
    def get(self, job_id):
        return load_job(job_id)


class PingHandler(tornado.web.RequestHandler):
    def get(self):
        return 1
"""
TORNADO_HELPER_LAST = (
    TORNADO_HELPER.replace("class JobHandler", "class TmpA")
    .replace("class PingHandler", "class JobHandler")
    .replace("class TmpA", "class PingHandler")
    .replace("    def get(self, job_id):\n        return load_job(job_id)\n", "    def get(self):\n        return 1\nXX")
    .replace("    def get(self):\n        return 1\n\n\nclass JobHandler", "XXclass JobHandler")
)
TORNADO_HELPER_SECOND = (
    "import tornado.web\n\n\ndef load_job(job_id):\n    return job_id\n\n\nclass PingHandler(tornado.web.RequestHandler):\n"
    "    def get(self):\n        return 1\n\n\nclass JobHandler(tornado.web.RequestHandler):\n    def get(self, job_id):\n"
    "        return load_job(job_id)\n"
)
FLASK_TWO = """from flask import Blueprint

bp = Blueprint("jobs", __name__)


def load_job(job_id):
    return job_id


@bp.route("/a/<job_id>")
def view(job_id):
    return load_job(job_id)


@bp.route("/b")
def view():
    return "ok"
"""
JAVA_HELPER_OVERLOAD = (
    "class X extends Descriptor<Thing> {\n public Object doSubmit() {\n  return check(1);\n }\n"
    " public Object doSubmit(int a, int b) {\n  return 1;\n }\n private Object check(int x) {\n  return x;\n }\n}"
)


def _same(prefix, body):
    """A route and its helpers in one file: a Python bare call binds only to a declaration of the caller's own file."""
    head = 'from fastapi import APIRouter\n\nrouter = APIRouter(prefix="/api/jobs")\n\n\n'
    return head + prefix + '\n\n@router.get("/{job_id}")\nasync def get_job(job_id: str) -> dict:\n    return ' + body + "\n"


def _same_shape(prefix, body):
    text = _same(prefix, body)
    line = text.splitlines().index("async def get_job(job_id: str) -> dict:") + 2
    return (ROUTER, {ROUTER: text}, ([[line - 1, line]], line), "to be read", None)


SERVICES = "services/jobs.py"
ITEMS_JOBS = "app/jobs.ts"
TS_LOADER_PROP = 'import { jobs } from "../jobs";\n\nexport async function loader({ params }) {\n  return jobs.rows;\n}\n'

# The 41 shapes of the fifth review (overrides, decorators, properties, callbacks, reassignment, same-name callers),
# in its order. Each read "operation not recognised" or "no entry recognised" where it no longer does.
REVIEW_5 = {
    # PHP and Java: `$this->load()` / `load()` binds to the one `load` of the caller's file; an override elsewhere
    # holds the operation.
    "php-subclass-override": (
        "Base.php",
        {"Base.php": PHP_BASE, "Sub.php": PHP_SUB, "Editor.php": PHP_EDITOR, "routes/web.php": PHP_ROUTES},
        ([[3, 5]], 4),
        "to be read",
        None,
    ),
    "php-subclass-abstract": (
        "Base.php",
        {"Base.php": PHP_BASE_ABSTRACT, "Sub.php": PHP_SUB, "Editor.php": PHP_EDITOR, "routes/web.php": PHP_ROUTES},
        ([[3, 5]], 4),
        "to be read",
        None,
    ),
    "php-subclass-control": (
        "Base.php",
        {"Base.php": PHP_BASE.replace("return null;", "Product::save();"), "Editor.php": PHP_EDITOR, "routes/web.php": PHP_ROUTES},
        ([[3, 5]], 4),
        1,
        None,
    ),
    "java-abstract-template": (
        "Base.java",
        {"Base.java": JAVA_BASE, "Sub.java": JAVA_SUB, "X.java": JAVA_ENTRY},
        ([[2, 4]], 3),
        "to be read",
        None,
    ),
    "java-concrete-override": (
        "Base.java",
        {"Base.java": JAVA_BASE_CONCRETE, "Sub.java": JAVA_SUB, "X.java": JAVA_ENTRY},
        ([[2, 4]], 3),
        "to be read",
        None,
    ),
    "java-override-control": (
        "Base.java",
        {"Base.java": JAVA_BASE_CONCRETE.replace("return null;", "return lookupCredentials();"), "X.java": JAVA_ENTRY},
        ([[2, 4]], 3),
        1,
        None,
    ),
    # Python: properties, decorators, callbacks, reassignment, a context manager, nested functions of one name.
    "py-property-helper": (
        SERVICES,
        {
            ROUTER: _routed("from ..services.jobs import summary", "return summary(job_id)"),
            SERVICES: PROPERTY_ONLY + "\n\ndef summary(job_id):\n    return JOB.rows\n",
        },
        ([[8, 9]], 9),
        "to be read",
        None,
    ),
    "py-property-handler": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import JOB", "return JOB.rows"), SERVICES: PROPERTY},
        ([[8, 10]], 10),
        "to be read",
        None,
    ),
    "py-decorator-wrapper": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import touch", "return touch(job_id)"), SERVICES: DECORATED},
        ([[8, 10]], 10),
        "to be read",
        None,
    ),
    "py-callback-namesake": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import apply, fetch", "return apply(job_id, fetch)"), SERVICES: CALLBACK_NAMESAKE},
        ([[8, 10]], 10),
        "to be read",
        None,
    ),
    "py-callback-plain": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import apply, fetch", "return apply(job_id, fetch)"), SERVICES: CALLBACK_PLAIN},
        ([[8, 10]], 10),
        "to be read",
        None,
    ),
    "py-reassigned": (
        ROUTER,
        {ROUTER: _routed("from ..services.jobs import load", "return load(job_id)"), SERVICES: REASSIGNED},
        ([[8, 10]], 10),
        "to be read",
        None,
    ),
    "py-context-manager": (
        SERVICES,
        {
            ROUTER: _routed("from ..services.jobs import run_tx", "return run_tx(job_id)"),
            SERVICES: CONTEXT + "\n\ndef run_tx(job_id):\n    with TX:\n        return job_id\n",
        },
        ([[13, 15]], 14),
        "to be read",
        None,
    ),
    "py-nested-twice-outer": (ROUTER, {ROUTER: NESTED_TWICE}, ([[8, 12]], 12), "to be read", None),
    "py-nested-twice-inner": (ROUTER, {ROUTER: NESTED_TWICE}, ([[8, 12]], 11), "to be read", None),
    # JavaScript and TypeScript: a getter, callbacks, a wrapped constant, a reassigned function.
    "ts-getter-loader": (ITEMS_TS, {ITEMS_TS: TS_LOADER_PROP, ITEMS_JOBS: TS_GETTER}, REMIX, "to be read", None),
    "ts-callback-arrow": (
        ITEMS_TS,
        {
            ITEMS_TS: _loader('import { withTx } from "../jobs";', 'return withTx(async () => db.query("select 1", params.id));'),
            ITEMS_JOBS: "export function withTx(fn) {\n  return fn();\n}\n",
        },
        REMIX,
        "to be read",
        None,
    ),
    "ts-callback-fnref": (
        ITEMS_TS,
        {
            ITEMS_TS: _loader('import { run, fetchRows } from "../jobs";', "return run(fetchRows);"),
            ITEMS_JOBS: "export function run(fn) {\n  return fn();\n}\nexport function fetchRows() {\n  return db.query('select 1');\n}\n",
        },
        REMIX,
        1,
        None,
    ),
    "ts-wrapped-const": (
        ITEMS_TS,
        {ITEMS_TS: _loader('import { touch } from "../jobs";', "return touch(params.id);"), ITEMS_JOBS: TS_DECORATED_FN},
        REMIX,
        "to be read",
        None,
    ),
    "ts-reassigned": (
        ITEMS_TS,
        {ITEMS_TS: _loader('import { load } from "../jobs";', "return load(params.id);"), ITEMS_JOBS: TS_REASSIGN},
        REMIX,
        "to be read",
        None,
    ),
    # A route and its helpers in one file.
    "py-same-decorator-wrapper": _same_shape(DECORATED, "touch(job_id)"),
    "py-same-callback-namesake": _same_shape(CALLBACK_NAMESAKE, "apply(job_id, fetch)"),
    "py-same-reassigned": _same_shape(REASSIGNED, "load(job_id)"),
    "py-same-property-helper": _same_shape(
        PROPERTY_ONLY + "\n\nJOB = None\n\n\ndef summary(job_id):\n    return JOB.rows\n", "summary(job_id)"
    ),
    "py-same-context-manager": _same_shape(
        CONTEXT + "\n\nTX = None\n\n\ndef run_tx(job_id):\n    with TX:\n        return job_id\n", "run_tx(job_id)"
    ),
    "py-same-partial": _same_shape(
        "import functools\n\n\ndef _load(conn, job_id):\n    return db.execute('select 1', job_id)\n\n\n"
        "load = functools.partial(_load, None)\n",
        "load(job_id)",
    ),
    "py-same-getattr": _same_shape(
        "class Lazy:\n    def __getattr__(self, name):\n        return db.execute('select 1', name)\n\n\nLAZY = Lazy()\n\n\n"
        "def peek(job_id):\n    return LAZY.rows\n",
        "peek(job_id)",
    ),
    "py-same-generator": _same_shape(
        "def rows(job_id):\n    yield db.execute('select 1', job_id)\n\n\ndef first(job_id):\n    return rows(job_id)\n", "first(job_id)"
    ),
    "ts-getter-op-loader": (ITEMS_TS, {ITEMS_TS: TS_LOADER_PROP, ITEMS_JOBS: TS_GETTER_OP}, REMIX, "to be read", None),
    "ts-same-getter-op": (
        ITEMS_TS,
        {
            ITEMS_TS: "const jobs = {\n  get rows() {\n    return db.query('select 1', this.id);\n  },\n};\n\n"
            "export async function loader({ params }) {\n  return jobs.rows;\n}\n"
        },
        ([[7, 9]], 8),
        "to be read",
        None,
    ),
    "ts-same-template": (
        ITEMS_TS,
        {
            ITEMS_TS: "function load(id) {\n  return id;\n}\n\nexport async function loader({ params }) {\n  return load(params.id);\n}\n",
            "app/other.ts": "export function load(id) {\n  return db.query('select 1', id);\n}\n",
        },
        ([[5, 7]], 6),
        "to be read",
        None,
    ),
    # PHP property magic; a Java callback whose parameter is named like a method of another class.
    "php-magic-get": (
        "Editor.php",
        {
            "Editor.php": "<?php class Editor extends Controller { public function store($id) { return $this->rows; } "
            "public function __get($n) { Product::save(); } }",
            "routes/web.php": PHP_ROUTES,
        },
        ([[1, 1]], 1),
        "to be read",
        None,
    ),
    "java-callback-namesake": (
        "Base.java",
        {
            "Base.java": "class Base {\n public Object handle(java.util.function.Supplier<Object> load) {\n  return load.get();\n }\n}",
            "Sub.java": "class Sub { Object get() { return null; } Object fetch() { return lookupCredentials(); } }",
            "X.java": JAVA_ENTRY,
        },
        ([[2, 4]], 3),
        "to be read",
        None,
    ),
    # The IR names an arrow after its bare parameter; the ranges name a constant's arrow after its declarator.
    "ts-param-named-arrow": (ITEMS_TS, {ITEMS_TS: TS_PARAM_ARROW}, ([[1, 7]], 2), "to be read", None),
    "ts-param-named-arrow-inner": (ITEMS_TS, {ITEMS_TS: TS_PARAM_ARROW}, ([[1, 7]], 6), "to be read", None),
    # A helper of one of two handlers that share a name.
    "tornado-helper-of-first-get": ("app/handlers.py", {"app/handlers.py": TORNADO_HELPER}, ([[4, 5]], 5), "to be read", None),
    "tornado-helper-of-last-get": ("app/handlers.py", {"app/handlers.py": TORNADO_HELPER_LAST}, ([[4, 5]], 5), "to be read", None),
    "flask-helper-of-first-view": ("app/views.py", {"app/views.py": FLASK_TWO}, ([[6, 7]], 7), "to be read", None),
    "tornado-helper-control-one-get": (
        "app/handlers.py",
        {"app/handlers.py": TORNADO_HELPER.split("\n\nclass PingHandler")[0] + "\n"},
        ([[4, 5]], 5),
        "to be read",
        None,
    ),
    "tornado-helper-of-second-get": ("app/handlers.py", {"app/handlers.py": TORNADO_HELPER_SECOND}, ([[4, 5]], 5), "to be read", None),
    "java-helper-of-first-overload": ("Fixture.java", {"Fixture.java": JAVA_HELPER_OVERLOAD}, ([[8, 10]], 9), "to be read", None),
}
ADVERSARIAL = {**REVIEWED, **REVIEW_5}
FAMILY = {"py": "python", "ts": "javascript", "js": "javascript", "php": "php", "java": "java"}


def _family(path):
    return FAMILY[path.rpartition(".")[2]]


def _reading(tmp_path, changed, files, lines, line):
    """The statement of the asked row (a number for traces), the reasons located for its function (by the function's
    first and last line, as the prover records them), and the fixture."""
    for path in files:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(
        tmp_path, files[changed], {path: text for path, text in files.items() if path != changed}, lines=lines, name=changed
    )
    row, result = _row(root, change, changed, line)
    ctx = Context(root, change)
    span = trace_producer._changed_function(changed, line, ctx)
    located = [
        record["reason"]
        for record in result.location_reasons
        if record["path"] == changed and (record.get("start_line"), record.get("end_line")) == (span.start, span.end)
    ]
    statement = row["feature.trace.trace"]
    return (statement if isinstance(statement, str) else len(statement)), located, (ctx, result, span)


def _holds_operation(ctx, path, name):
    """The operations the prover's facts recognise in the function `name` of `path`."""
    ir, text = ctx.ir(path), ctx.read(path)
    return [op.fact_id for op in find_operations(ir, load_obligation_facts().for_language(ir.language), text=text) if op.function == name]


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_adversarial_shapes_state_positive_facts_only(tmp_path, name):
    _assert_shape(tmp_path, *ADVERSARIAL[name])


def _assert_shape(tmp_path, changed, files, asked, expected, evidence):
    """The asked row of a shape states `expected`, and a "call unresolved" rests on `evidence` (the called name, the
    file declaring it, the operation that declaration holds). Returns the prover's result."""
    lines, line = asked
    statement, located, (ctx, result, span) = _reading(tmp_path, changed, files, lines, line)
    assert statement == expected and statement not in NEGATIVE
    assert (statement == "call unresolved") == (evidence is not None)
    if isinstance(statement, int):
        return result
    # A row without a trace states "call unresolved" exactly where the prover located it for the asked function.
    assert located == (["call_unresolved"] if evidence else [])
    if evidence:
        # The positive fact, from the source: the function calls the name, a declaration of that name in a file of
        # the calling file's language family holds an operation, and a call of the change is bound to no single target.
        called, declaring, operation = evidence
        asked = "\n".join(ctx.read(changed).splitlines()[span.start - 1 : span.end])
        assert f"{called}(" in asked
        assert _family(declaring) == _family(changed)
        (declared,) = [other for other in ctx.ranges(declaring) if other.name == called]
        assert operation in "\n".join(ctx.read(declaring).splitlines()[declared.start - 1 : declared.end])
        assert _holds_operation(ctx, declaring, called)
        counts = result.coverage.resolution_counts
        assert counts.get("unresolved_calls", 0) + counts.get("incomplete_calls", 0) >= 1
    return result


def test_the_adversarial_table_holds_every_shape_of_the_two_reviews():
    assert len(REVIEWED) == 33 and len(REVIEW_5) == 41 and len(ADVERSARIAL) == 74
    assert sorted(name for name, entry in ADVERSARIAL.items() if entry[3] == "call unresolved") == [
        "php-arity-narrowed",
        "py-class-attr",
        "py-import-plain-load",
        "py-module-alias",
        "remix-destructured-require",
        "remix-function-decl-control",
        "remix-import-plain",
        "tornado-inherited",
    ]


# ---- the same name in one file, in two files, in two languages ----

SAME_NAME = """from flask import Flask

from .services import jobs

app = Flask(__name__)


@app.route("/a/<key>")
def describe(key):
    return jobs.get(key)


@app.route("/b/<key>")
def BNAME(key):
    return jobs.get(key)
"""


@pytest.mark.parametrize("line", [9, 14])
def test_reason_of_a_name_two_functions_of_the_file_share_is_not_taken(tmp_path, line):
    # Both functions call `jobs.get`, bound to nothing, and `get` reads a row. The prover keys a function by file and
    # name: with two `describe` in the file, it read one, so neither row takes a reason. With two names, each does.
    for second, statement in (("describe", "to be read"), ("summary", "call unresolved")):
        (tmp_path / second / "services").mkdir(parents=True)
        files = {"services/jobs.py": GET_READS}
        root, change = repository(tmp_path / second, SAME_NAME.replace("BNAME", second), files, lines=[[8, 15]], name="app.py")
        row, result = _row(root, change, "app.py", line)
        located = {record["function"] for record in result.location_reasons if record["reason"] == "call_unresolved"}
        assert located == ({"describe", "summary"} if second == "summary" else set())
        assert row["feature.trace.trace"] == statement


def test_reason_located_by_a_name_two_overloads_share_is_not_taken(tmp_path, monkeypatch):
    # The same with a stated reason for `doTestConnection`. A record names its function by its lines: of two overloads
    # only the one on them takes it (the prover itself locates neither of two functions of one name, above). A record
    # that carries the shared name and no lines is taken by none.
    two = ROUTE.replace(" }\n}", " }\n public Object doTestConnection(int a) {\n  return 1;\n }\n}")
    by_name = {"path": "Fixture.java", "function": "doTestConnection", "reason": "call_unresolved"}
    cases = (
        (ROUTE, [_located("call_unresolved")], {2: "call unresolved"}),
        (two, [_located("call_unresolved")], {2: "call unresolved", 6: "to be read"}),
        (two, [_located("call_unresolved", lines=(6, 8))], {2: "to be read", 6: "call unresolved"}),
        (ROUTE, [by_name], {2: "to be read"}),
        (two, [by_name], {2: "to be read", 6: "to be read"}),
    )
    for index, (text, records, statements) in enumerate(cases):
        monkeypatch.setattr(trace_producer, "prove_change", _stub_reasons(records))
        where = tmp_path / str(index)
        where.mkdir()
        root, change = repository(where, text, lines=[[2, 8]])
        got = {line: TRACE.compute(root, change, "Fixture.java", line, Context(root, change))["feature.trace.trace"] for line in statements}
        assert got == statements


CALLS_GET = _routed("from ..services import jobs as js", "return await js.get(job_id)")
CALLS_NOTHING = _routed("", "return {'id': job_id}")


@pytest.mark.parametrize("holder", ["routers/a.py", "routers/b.py"])
@pytest.mark.parametrize("order", [("routers/a.py", "routers/b.py"), ("routers/b.py", "routers/a.py")])
def test_reason_of_a_namesake_in_another_file_of_the_change_is_not_taken(tmp_path, holder, order):
    # `get_job` in two files of one change: the one in `holder` calls `js.get`, bound to nothing, and `get` reads a row;
    # the other calls nothing. Whichever file holds the call and whichever the change lists first, only its row says so.
    other = next(path for path in order if path != holder)
    (tmp_path / "routers").mkdir()
    files = {holder: CALLS_GET, other: CALLS_NOTHING, "services/jobs.py": GET_READS}
    root, change = repository(
        tmp_path, files[order[0]], {path: text for path, text in files.items() if path != order[0]}, [[8, 10]], order[0]
    )
    change["files"].append({"path": order[1], "head_lines": [[8, 10]]})
    ctx = Context(root, change)
    rows = {path: TRACE.compute(root, change, path, 9, ctx) for path in order}
    assert all(row["provenance.trace.ok"] and row["provenance.trace.bytes_read"] > 0 for row in rows.values())
    assert {path: row["feature.trace.trace"] for path, row in rows.items()} == {holder: "call unresolved", other: "to be read"}
    located = [(record["path"], record["function"]) for record in trace_producer._prover_result(root, change, ctx).location_reasons]
    assert located == [(holder, "get_job")]


TS_ROUTE = "app/routes/items.ts"


@pytest.mark.parametrize(
    "changed,body,declaring,statement",
    [
        # A Python call whose only namesake holding an operation is TypeScript's, and the reverse: no statement.
        (ROUTER, _routed("from ..services import jobs as js", "return await js.get(job_id)"), "web/api.ts", "to be read"),
        (TS_ROUTE, _loader('import * as jobs from "../jobs";', "return jobs.get(params.id);"), "services/jobs.py", "to be read"),
        # JavaScript and TypeScript are one family, either way.
        (TS_ROUTE, _loader('import * as jobs from "../jobs";', "return jobs.get(params.id);"), "app/jobs.js", "call unresolved"),
        (
            "app/routes/items.js",
            _loader('const jobs = require("../jobs");', "return jobs.get(params.id);"),
            "app/jobs.ts",
            "call unresolved",
        ),
    ],
    ids=["py-calls-ts", "ts-calls-py", "ts-calls-js", "js-calls-ts"],
)
def test_call_unresolved_only_by_a_namesake_of_the_calling_language_family(tmp_path, changed, body, declaring, statement):
    reads = {"py": GET_READS, "ts": TS_GET_ROW.replace("getRow", "get"), "js": JS_GET_ROW.replace("getRow", "get")}
    keeps = {"py": "def get(job_id):\n    return job_id\n", "ts": "export function get(id) {\n  return id;\n}\n"}
    files = {changed: body, declaring: reads[declaring.rpartition(".")[2]]}
    if _family(declaring) != _family(changed):
        # a namesake of the calling family that holds no operation, beside the one of the other family that does
        files["services/keep.py" if changed.endswith(".py") else "app/keep.ts"] = keeps["py" if changed.endswith(".py") else "ts"]
    lines, line = PY if changed == ROUTER else REMIX
    got, located, (ctx, result, span) = _reading(tmp_path, changed, files, lines, line)
    assert _holds_operation(ctx, declaring, "get")
    assert (got, located) == (statement, ["call_unresolved"] if statement == "call unresolved" else [])


OWN_AND_UNRESOLVED = FLASK_SHARED_NAME.replace("    return load(key)\n", "    row = Item.query.get(key)\n    return load(key) or row\n")


def test_a_trace_comes_before_call_unresolved_on_the_prover(tmp_path):
    # `show` reads a row itself, and its call to the two `load` is bound to no single target while both read one: the
    # prover locates "call_unresolved" for `show`, and the row states the trace.
    root, change = repository(tmp_path, OWN_AND_UNRESOLVED, name="app.py", lines=[[13, 16]])
    row, result = _row(root, change, "app.py", 14)
    assert {"path": "app.py", "function": "show", "reason": "call_unresolved", "start_line": 14, "end_line": 16} in result.location_reasons
    assert result.trace_nodes and all(nodes == (("app.py", 14, 16),) for nodes in result.trace_nodes)
    assert isinstance(row["feature.trace.trace"], list) and row["feature.trace.trace"]


# ---- the sixth review: a record names its function by its lines, not its name ----
#
# A row names a function by its declarator (`source.declarator_name`), the prover's IR by its parser; in JavaScript and
# TypeScript the two differ (`exports.load = function realName`, an arrow named after its parameter, a function held in
# an object's key). By name, "call unresolved" landed on another function of the file that has the IR's name and no
# call, while its owner's row read "to be read". Each shape is asked twice: on the row that took another function's
# record, and on the row of the function the IR holds the call in (an arrow is an anonymous span, so its row is that
# of the function around it, whose lines are not the arrow's). The last item: the functions the prover located in the
# changed file, by IR name and lines.

JS_ATTACH = "export function attach(h) {\n  return db.query('insert', h);\n}\n"
JS_FMT_QUERY = "export function fmt(r) {\n  return db.query('select 1', r);\n}\n"
LAMBDA_HANDLER = (
    "export const handler = async (event) => {\n  return event;\n};\n"
    "export function register(list) {\n  list.forEach(handler => attach(handler));\n}\n"
)
PARAM_ARROW = (
    "export function list(ids: string[]) {\n  return ids.map(id => getRow(id));\n}\nconst id = (value: string) => {\n  return value;\n};\n"
)
EXPORTS_CROSS = "exports.load = function realName(id) {\n  return id;\n};\nexports.other = function load(id) {\n  return getRow(id);\n};\n"
EXPORTS_ARROW = (
    "module.exports.get = function getUser(req) {\n  return getRow(req.id);\n};\nconst getUser = async (id) => {\n  return id;\n};\n"
)
OBJECT_METHOD = "const api = {\n  list: function load(id) {\n    return getRow(id);\n  },\n};\nconst load = (id) => {\n  return id;\n};\n"
INLINE_ARROW = "function fmt(r) {\n  return r;\n}\nexport function list(ids) {\n  return fmt(ids.map((id) => getRow(id)));\n}\n"
ONE_LINE_ARROW = "function fmt(r) {\n  return r;\n}\nexport function list(ids) { return fmt(ids.map((id) => getRow(id))); }\n"
GET_ROW_EVIDENCE = ("getRow", "app/b.js", "db.query")
REVIEW_6 = {
    "js-lambda-handler-collision": (
        "app/a.js",
        {"app/a.js": LAMBDA_HANDLER, "app/b.js": JS_ATTACH},
        ([[1, 6]], 2),
        "to be read",
        None,
        [("handler", 5, 5)],
    ),
    "js-lambda-handler-owner": (
        "app/a.js",
        {"app/a.js": LAMBDA_HANDLER, "app/b.js": JS_ATTACH},
        ([[1, 6]], 5),
        "to be read",
        None,
        [("handler", 5, 5)],
    ),
    "ts-param-arrow-collision": (
        "app/a.ts",
        {"app/a.ts": PARAM_ARROW, "app/b.ts": TS_GET_ROW},
        ([[1, 6]], 5),
        "to be read",
        None,
        [("id", 2, 2)],
    ),
    "ts-param-arrow-owner": (
        "app/a.ts",
        {"app/a.ts": PARAM_ARROW, "app/b.ts": TS_GET_ROW},
        ([[1, 6]], 2),
        "to be read",
        None,
        [("id", 2, 2)],
    ),
    "js-exports-cross": (
        "app/a.js",
        {"app/a.js": EXPORTS_CROSS, "app/b.js": JS_GET_ROW},
        ([[1, 6]], 2),
        "to be read",
        None,
        [("load", 4, 6)],
    ),
    "js-exports-cross-owner": (
        "app/a.js",
        {"app/a.js": EXPORTS_CROSS, "app/b.js": JS_GET_ROW},
        ([[1, 6]], 5),
        "call unresolved",
        GET_ROW_EVIDENCE,
        [("load", 4, 6)],
    ),
    "js-module-exports-arrow": (
        "app/a.js",
        {"app/a.js": EXPORTS_ARROW, "app/b.js": JS_GET_ROW},
        ([[1, 6]], 5),
        "to be read",
        None,
        [("getUser", 1, 3)],
    ),
    "js-module-exports-arrow-owner": (
        "app/a.js",
        {"app/a.js": EXPORTS_ARROW, "app/b.js": JS_GET_ROW},
        ([[1, 6]], 2),
        "call unresolved",
        GET_ROW_EVIDENCE,
        [("getUser", 1, 3)],
    ),
    "js-object-method-collision": (
        "app/a.js",
        {"app/a.js": OBJECT_METHOD, "app/b.js": JS_GET_ROW},
        ([[1, 8]], 7),
        "to be read",
        None,
        [("load", 2, 4)],
    ),
    "js-object-method-owner": (
        "app/a.js",
        {"app/a.js": OBJECT_METHOD, "app/b.js": JS_GET_ROW},
        ([[1, 8]], 3),
        "call unresolved",
        GET_ROW_EVIDENCE,
        [("load", 2, 4)],
    ),
    # `fmt` binds exactly to the file's own `fmt`, which holds no operation (another file's `fmt` does); `getRow` is
    # called in the arrow, not in `list`: the row of `list` reads "to be read", the arrow is located on its own line.
    "js-inline-arrow-multiline": (
        "app/a.js",
        {"app/a.js": INLINE_ARROW, "app/b.js": JS_GET_ROW, "app/c.js": JS_FMT_QUERY},
        ([[1, 6]], 5),
        "to be read",
        None,
        [("<anon>", 5, 5)],
    ),
    # The arrow and `list` start and end on one line: the lines would name two functions, so neither is located.
    "js-inline-arrow-one-line": (
        "app/a.js",
        {"app/a.js": ONE_LINE_ARROW, "app/b.js": JS_GET_ROW, "app/c.js": JS_FMT_QUERY},
        ([[1, 4]], 4),
        "to be read",
        None,
        [],
    ),
    # The arrow starts on `list`'s first line and ends there, `list` a line later: the arrow's lines are its own, and
    # its span is the innermost at line 1 (named `list` by the line's declarator). Its row states it; `list`'s does not.
    "js-arrow-on-the-first-line": (
        "app/a.js",
        {"app/a.js": "export function list(ids) { return ids.map((id) => getRow(id));\n}\n", "app/b.js": JS_GET_ROW},
        ([[1, 2]], 1),
        "call unresolved",
        GET_ROW_EVIDENCE,
        [("<anon>", 1, 1)],
    ),
    # The arrow ends on `list`'s last line and starts there: still its own lines (an anonymous span, so the row at line
    # 2 is `list`'s, which reads "to be read").
    "js-arrow-on-the-last-line": (
        "app/a.js",
        {"app/a.js": "export function list(ids) {\n  return ids.map((id) => getRow(id)); }\n", "app/b.js": JS_GET_ROW},
        ([[1, 2]], 2),
        "to be read",
        None,
        [("<anon>", 2, 2)],
    ),
    # A function that is the whole file (no newline after it) has the module's lines; the module is no function a row
    # asks about, so the function is still located.
    "py-function-is-the-whole-file": (
        "app/svc.py",
        {"app/svc.py": "def helper(k):\n    return jobs.get(k)", "services/jobs.py": GET_READS},
        ([[1, 2]], 2),
        "call unresolved",
        ("get", "services/jobs.py", "db.execute"),
        [("helper", 1, 2)],
    ),
}


@pytest.mark.parametrize("name", list(REVIEW_6))
def test_a_record_names_its_function_by_its_lines_not_its_name(tmp_path, name):
    changed, *shape, records = REVIEW_6[name]
    result = _assert_shape(tmp_path, changed, *shape)
    located = [
        (record["function"], record["start_line"], record["end_line"]) for record in result.location_reasons if record["path"] == changed
    ]
    assert located == records


SAME_LINES_CALLS = "from api import ops\n\n\ndef get_job(k):\n    return ops.fetch(k)\n"
SAME_LINES_KEEPS = "import os\n\n\ndef get_job(k):\n    return k\n"
FETCH_READS = "def fetch(k):\n    return db.execute('select 1', k)\n"


@pytest.mark.parametrize("holder", ["app.py", "api/app.py"])
def test_a_record_is_taken_by_its_own_file_only_not_one_whose_path_ends_alike(tmp_path, holder):
    # `get_job` on lines 4 and 5 of `app.py` and of `api/app.py`, both touched: the one in `holder` calls `ops.fetch`,
    # bound to nothing, and `fetch` reads a row. The two paths end alike and the two functions have the same name and
    # lines: only the holder's row states it.
    other = "api/app.py" if holder == "app.py" else "app.py"
    (tmp_path / "api").mkdir()
    files = {holder: SAME_LINES_CALLS, other: SAME_LINES_KEEPS, "api/ops.py": FETCH_READS}
    root, change = repository(
        tmp_path, files["app.py"], {path: text for path, text in files.items() if path != "app.py"}, [[1, 5]], "app.py"
    )
    change["files"].append({"path": "api/app.py", "head_lines": [[1, 5]]})
    ctx = Context(root, change)
    rows = {path: TRACE.compute(root, change, path, 4, ctx) for path in ("app.py", "api/app.py")}
    assert all(row["provenance.trace.ok"] and row["provenance.trace.bytes_read"] > 0 for row in rows.values())
    assert {path: row["feature.trace.trace"] for path, row in rows.items()} == {holder: "call unresolved", other: "to be read"}
    located = trace_producer._prover_result(root, change, ctx).location_reasons
    assert located == ({"path": holder, "function": "get_job", "reason": "call_unresolved", "start_line": 4, "end_line": 5},)


@pytest.mark.parametrize(
    "path,text",
    [
        ("a.py", "import x\n\n\n@app.route('/a')\n@login\ndef view(k):\n    return k\n"),
        ("a.py", "class A:\n    @property\n    def rows(self):\n        return 1\n\n    async def run(self, k):\n        return k\n"),
        ("a.ts", "export default async function handler(req) {\n  return req;\n}\n"),
        ("a.ts", "export const getRow = async (id: string) => {\n  return id;\n};\n"),
        ("a.ts", "class C {\n  @Get(':id')\n  find(@Param('id') id: string) {\n    return id;\n  }\n}\n"),
        ("a.js", EXPORTS_CROSS),
        ("a.js", OBJECT_METHOD),
        ("A.java", 'class A {\n  @GetMapping("/a")\n  @ResponseBody\n  public String a(String k) {\n    return k;\n  }\n}\n'),
        ("A.php", "<?php\nclass A {\n  #[Route('/a')]\n  public function a($k) {\n    return $k;\n  }\n}\n"),
    ],
    ids=[
        "py-decorators",
        "py-methods",
        "ts-export-default",
        "ts-const-arrow",
        "ts-decorated-method",
        "js-exports",
        "js-object",
        "java-annotations",
        "php-attribute",
    ],
)
def test_a_row_span_and_the_prover_function_have_the_same_lines(tmp_path, path, text):
    # The match by lines rests on this: a row's spans, read before any prover ran, and the prover's IR functions start
    # and end on the same lines, whatever the decorators, annotations, attributes or `export` and `const x =` before them.
    root, change = repository(tmp_path, text, name=path)
    ctx = Context(root, change)
    spans = sorted((span.start, span.end) for span in ctx.ranges(path) if span.kind != "module")
    functions = sorted((fn.start_line, fn.end_line) for fn in Context(root, change).ir(path).functions if fn.name != "<module>")
    assert spans and spans == functions
