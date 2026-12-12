"""Prover integration on instrumented local Git fixtures."""

import subprocess
from pathlib import Path

import pytest

# design.md Amendment 21 as a property of every fixture of this file: the trace producer states no negative phrase.
from test_hunt_annotations_trace import _positive_statements_only  # noqa: F401

from openultrasast.hunt.producers import Context, _Absent
from openultrasast.hunt.prover import prove_change


def repository(tmp_path, text, extra=None, lines=None, name="Fixture.java"):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    (tmp_path / name).write_text("class Plain {}\n")
    git("add", name)
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / name).write_text(text)
    for path, value in (extra or {}).items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(value)
        git("add", path)
    git("add", name)
    git("commit", "-qm", "head")
    change = dict(
        id="fixture",
        repo="fixture/app",
        kind="ordinary",
        base=base,
        head=git("rev-parse", "HEAD"),
        files=[{"path": name, "head_lines": lines or [[1, len(text.splitlines())]]}],
    )
    return tmp_path, change


@pytest.mark.parametrize("guard,findings", [("", 1), ("Jenkins.get().checkPermission(Jenkins.ADMINISTER);", 0)])
def test_stapler_verdict(tmp_path, guard, findings):
    root, change = repository(
        tmp_path,
        f"""class X extends Descriptor<Thing> {{
 public Object doTestConnection() {{
  {guard}
  return CredentialsProvider.lookupCredentials(Thing.class);
 }}
}}""",
    )
    ctx = Context(root, change)
    result = prove_change(root, change, ctx)
    assert len(result.findings) == findings
    assert len(result.traces) == 1
    assert result.traces[0]["missing"] == ("path_guard" if findings else None)
    assert result.traces[0]["dominating"] == ([] if findings else ["path_guard"])
    assert result.coverage.operations_checked == 1
    assert result.coverage.operations_discharged == 1 - findings
    assert result.coverage.reached == 1
    assert len(ctx.read("Fixture.java").encode()) > 0
    if findings:
        (finding,) = result.findings
        assert finding["family"] == "access_control" and finding["function"] == "doTestConnection"
        assert finding["id"] == "obligation:protected_read:Fixture.java:4:path_guard"
        assert finding["entry"]["kind"] == "route" and finding["hops"] == [["Fixture.java::doTestConnection", None]]
        assert finding["operation"]["calls"] == ["lookupCredentials"] and finding["missing"] == "path_guard"
        assert finding["evidence"]
        assert finding["trace"] is result.traces[0]


def test_unrecognised_is_coverage_only(tmp_path):
    root, change = repository(tmp_path, "class Plain { public Object run() { return lookupCredentials(); } }")
    result = prove_change(root, change)
    assert not result.findings and result.coverage.frameworks_recognised == {}
    assert result.coverage.unchecked_by_reason["framework_unrecognised"] == 1


@pytest.mark.parametrize("guard_position,expected", [("before", 0), ("after", 1), ("none", 1)])
def test_callee_and_caller_guard_order(tmp_path, guard_position, expected):
    guard = "Jenkins.get().checkPermission(Jenkins.ADMINISTER);"
    root, change = repository(
        tmp_path,
        f"""class X extends Descriptor<Thing> {{
 public Object doTestConnection() {{
  {guard if guard_position == "before" else ""}
  Object result = Helper.readSecret();
  {guard if guard_position == "after" else ""}
  return result;
 }}
}}""",
        {"Helper.java": "class Helper { public static Object readSecret() { return lookupCredentials(); } }"},
        [[2, 7]],
    )
    result = prove_change(root, change)
    assert len(result.findings) == expected and result.coverage.operations_checked == 1
    if expected:
        assert result.findings[0]["path"] == "Helper.java"
        assert len(result.findings[0]["hops"]) == 2


def test_touched_helper_walks_to_entry(tmp_path):
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() { return readSecret(); }
 public Object readSecret() { return lookupCredentials(); }
}""",
        lines=[[3, 3]],
    )
    result = prove_change(root, change)
    assert len(result.findings) == 1 and len(result.findings[0]["hops"]) == 2


def test_all_paths_are_checked(tmp_path):
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doFirst() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  return readSecret();
 }
 public Object doSecond() { return readSecret(); }
 public Object readSecret() { return lookupCredentials(); }
}""",
        lines=[[7, 7]],
    )
    result = prove_change(root, change)
    assert len(result.findings) == 1 and result.coverage.operations_discharged == 0


def test_generated_output_and_parse_failure_counted(tmp_path):
    root, change = repository(
        tmp_path,
        "class X { public Object broken( { return lookupCredentials(); }",
        {"dist/bundle.java": "class X { public void doTest() {} }"},
    )
    change["files"].append({"path": "dist/bundle.java", "head_lines": [[1, 1]]})
    result = prove_change(root, change)
    assert not result.findings and result.coverage.unchecked_by_reason["parse_failed"] >= 1
    assert result.coverage.unchecked_by_reason["excluded_dir"] == 1


@pytest.mark.parametrize("exits,expected", [(True, 0), (False, 1)])
def test_caller_permission_predicate_requires_exit(tmp_path, exits, expected):
    root, change = repository(
        tmp_path,
        f"""class X extends Descriptor<Thing> {{
 public Object doTestConnection() {{
  boolean allowed = Jenkins.get().hasPermission(Jenkins.ADMINISTER);
  {"if (!allowed) {" if exits else ""}
  {"return null;" if exits else ""}
  {"}" if exits else ""}
  return Helper.readSecret();
 }}
}}""",
        {"Helper.java": "class Helper { public static Object readSecret() { return lookupCredentials(); } }"},
    )
    result = prove_change(root, change)
    assert len(result.findings) == expected and result.coverage.reached == 1
    assert result.coverage.operations_discharged == 1 - expected


def test_declared_public_route_suppresses_premise(tmp_path):
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() { return lookupCredentials(); }
}""",
        {".openultrasast/obligations.toml": 'version = 1\n[[route]]\npath = "doTestConnection"\naccess = "public"\n'},
    )
    result = prove_change(root, change)
    assert not result.findings and result.coverage.operations_checked == 1
    assert result.coverage.operations_discharged == 0
    assert result.traces[0]["access"] == "public"


def test_nonpublic_unreached_function_in_partly_covered_repo(tmp_path):
    root, change = repository(
        tmp_path,
        "class Plain { public Object run() { return lookupCredentials(); } }",
        {"Exposed.java": "class X extends Descriptor<Thing> { public void doTest() {} }"},
    )
    result = prove_change(root, change)
    assert result.coverage.frameworks_recognised == {"stapler": 1}
    assert result.coverage.unchecked_by_reason["framework_unrecognised"] == 1
    assert not result.findings


@pytest.mark.parametrize("guard,expected", [("", 1), ("checkPermission(ADMINISTER);", 0)])
def test_handler_without_listed_call(tmp_path, guard, expected):
    root, change = repository(
        tmp_path,
        f"""class X extends Descriptor<Thing> {{
 public Object doCheckValue() {{
  {guard}
  return 1;
 }}
}}""",
    )
    result = prove_change(root, change)
    assert len(result.findings) == expected and result.coverage.operations_checked == 1
    if expected:
        assert result.findings[0]["line"] == 2
        assert result.findings[0]["operation"]["id"] == "stapler-handler"


@pytest.mark.parametrize("middleware,expected", [("->middleware(['auth'])", 0), ("->middleware(['throttle:10'])", 1)])
def test_laravel_enforcement_in_prover(tmp_path, middleware, expected):
    root, change = repository(
        tmp_path,
        "class Plain {}",
        {
            "Editor.php": "<?php class Editor extends Controller { public function store() { Product::save(); } }",
            "routes/web.php": f"<?php Route::post('/items', [Editor::class, 'store']){middleware};",
        },
    )
    change["files"] = [{"path": "Editor.php", "head_lines": [[1, 1]]}]
    result = prove_change(root, change)
    assert len(result.findings) == expected and result.coverage.operations_checked == 1
    assert result.coverage.frameworks_recognised == {"laravel": 1}


@pytest.mark.parametrize("arrow", [False, True])
def test_remix_session_does_not_discharge_ownership(tmp_path, arrow):
    declaration = "export const action = async () =>" if arrow else "export async function action()"
    text = f"""{declaration} {{
 const user = await requireUser(request);
 return deactivateRecord(requestId);
}}"""
    root, change = repository(tmp_path, "class Plain {}", {"app/routes/items.ts": text})
    change["files"] = [{"path": "app/routes/items.ts", "head_lines": [[1, 4]]}]
    result = prove_change(root, change)
    assert result.coverage.operations_checked == 1 and result.coverage.operations_discharged == 0
    assert len(result.findings) == 1 and result.findings[0]["missing"] == "ownership_check"


@pytest.mark.parametrize("decorator,expected", [("", 1), ("@tornado.web.authenticated", 0)])
def test_tornado_enforcement_in_prover(tmp_path, decorator, expected):
    text = f"""import tornado.web
class Handler(tornado.web.RequestHandler):
    {decorator}
    def get(self):
        return 1
"""
    root, change = repository(tmp_path, "class Plain {}", {"app.py": text})
    change["files"] = [{"path": "app.py", "head_lines": [[1, 5]]}]
    result = prove_change(root, change)
    assert len(result.findings) == expected and result.coverage.operations_checked == 1


def test_symfony_yaml_is_read_by_prover(tmp_path):
    root, change = repository(
        tmp_path,
        "class Plain {}",
        {
            "Controller.php": (
                "<?php class Editor extends AbstractController { #[Route('/admin')] public function store() { Product::save(); } }"
            ),
            "config/packages/security.yaml": "security:\n  access_control:\n    - { path: ^/admin, roles: ROLE_ADMIN }\n",
        },
    )
    change["files"] = [{"path": "Controller.php", "head_lines": [[1, 1]]}]
    ctx = Context(root, change)
    result = prove_change(root, change, ctx)
    assert not result.findings and result.coverage.operations_discharged == 1
    assert len(ctx.texts["config/packages/security.yaml"].encode()) > 0


@pytest.mark.parametrize("exits,expected", [(True, 0), (False, 1)])
def test_handler_permission_predicate_requires_exit(tmp_path, exits, expected):
    root, change = repository(
        tmp_path,
        f"""class X extends Descriptor<Thing> {{
 public Object doCheckValue() {{
  boolean allowed = hasPermission(ADMINISTER);
  {"if (!allowed) {" if exits else ""}
  {"return null;" if exits else ""}
  {"}" if exits else ""}
  return 1;
 }}
}}""",
    )
    result = prove_change(root, change)
    assert len(result.findings) == expected and result.coverage.operations_discharged == 1 - expected


@pytest.mark.parametrize("public,expected_missing", [(False, ["path_guard", "ownership_check"]), (True, ["ownership_check"])])
def test_remix_missing_kinds_and_public_policy(tmp_path, public, expected_missing):
    extra = {"app/routes/items.ts": "export function action() { return deactivateRecord(requestId); }"}
    if public:
        extra[".openultrasast/obligations.toml"] = 'version = 1\n[[route]]\npath = "action"\naccess = "public"\n'
    root, change = repository(tmp_path, "class Plain {}", extra)
    change["files"] = [{"path": "app/routes/items.ts", "head_lines": [[1, 1]]}]
    result = prove_change(root, change)
    assert [finding["missing"] for finding in result.findings] == expected_missing


@pytest.mark.parametrize(
    "guard,findings,relation,effect",
    [
        (
            [" if (shared) {", "  Jenkins.get().checkPermission(Jenkins.ADMINISTER);", " }"],
            1,
            "some_paths",
            "throws",
        ),
        (
            [" if (!Jenkins.get().hasPermission(Jenkins.ADMINISTER)) {", '  throw new AccessDeniedException("denied");', " }"],
            0,
            "all_paths",
            "throws",
        ),
        ([" boolean allowed = Jenkins.get().hasPermission(Jenkins.ADMINISTER);"], 1, "all_paths", "value_only"),
    ],
)
def test_control_flow_decides_the_verdict_and_the_trace(tmp_path, guard, findings, relation, effect):
    body = "\n ".join(guard)
    root, change = repository(
        tmp_path,
        f"""class X extends Descriptor<Thing> {{
 public Object doTestConnection(@QueryParameter boolean shared) {{
 {body}
  return CredentialsProvider.lookupCredentials(Thing.class);
 }}
}}""",
    )
    result = prove_change(root, change)
    assert len(result.findings) == findings
    assert result.coverage.operations_discharged == 1 - findings
    trace = result.traces[0]
    assert trace["parameters"] == ["shared"]
    assert [(g["relation"], g["effect"]) for g in trace["hops"][0]["guards_before_call"]] == [(relation, effect)]
    assert not [item for item in result.degradations if item.get("reason") == "cfg_unavailable"]
    if relation == "some_paths":
        assert trace["missing"] == "path_guard" and trace["operation_context"]["conditions"] == []


def test_handler_operation_trace_carries_handler_parameters(tmp_path):
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doCheckValue(@QueryParameter String value, @AncestorInPath Item item) {
  return 1;
 }
}""",
    )
    result = prove_change(root, change)
    assert result.traces[0]["arguments"] == [["value", "request_input"], ["item", "request_input"]]


def test_unmodelled_function_is_judged_by_order_and_recorded(tmp_path):
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  outer: for (;;) { break outer; }
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
}""",
    )
    result = prove_change(root, change)
    assert not result.findings and result.coverage.operations_discharged == 1
    assert any(item.get("reason") == "cfg_unavailable" and item.get("function") == "doTestConnection" for item in result.degradations)


# ---- what a caller asking about one location reads (dspy-driver task 4.4 (c)) ----


def test_trace_nodes_name_each_hop_with_its_file(tmp_path):
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Object result = Helper.readSecret();
  return result;
 }
}""",
        {"Helper.java": "class Helper { public static Object readSecret() { return lookupCredentials(); } }"},
        [[2, 5]],
    )
    result = prove_change(root, change)
    assert len(result.traces) == len(result.trace_nodes) == 1
    assert result.trace_nodes[0] == (("Fixture.java", 2, 5), ("Helper.java", 1, 1))
    assert [hop["function"] for hop in result.traces[0]["hops"]] == ["doTestConnection", "readSecret"]
    judged = prove_change(root, change, judgment_mode=True)
    assert len(judged.traces) == len(judged.trace_nodes) == 1
    assert judged.trace_nodes[0] == (("Fixture.java", 2, 5), ("Helper.java", 1, 1))


def test_location_reasons_keep_only_the_files_the_prover_could_not_read(tmp_path):
    # The trace producer states positive facts only (design.md Amendment 21): of the counted reasons, the prover keeps
    # with their file those of a file it could not read into IR. What it failed to find (`unreached`) and a file it
    # left out (`excluded_dir`) are counted, as before task 4.4, and not located.
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() { return lookupCredentials(); }
 public Object run() { return lookupCredentials(); }
}""",
        {
            "dist/bundle.java": "class X { public void doTest() {} }",
            "Broken.java": "class X { public Object broken( { }",
            "main.go": "package main\n\nfunc handler(name string) string {\n\treturn name\n}\n",
            "main.c": "int handler(int x) {\n  return x + 1;\n}\n",
        },
    )
    change["files"] += [{"path": path, "head_lines": [[1, 1]]} for path in ("dist/bundle.java", "Broken.java", "main.go", "main.c")]
    result = prove_change(root, change)
    assert result.coverage.unchecked_by_reason == {
        "excluded_dir": 1,
        "parse_failed": 1,
        "language_unsupported": 1,
        "no_facts": 1,
        "unreached": 1,
    }
    assert sorted(result.location_reasons, key=lambda record: record["path"]) == [
        {"path": "Broken.java", "function": None, "reason": "parse_failed"},
        {"path": "main.c", "function": None, "reason": "no_facts"},
        {"path": "main.go", "function": None, "reason": "language_unsupported"},
    ]


def test_call_unresolved_is_located_and_not_counted(tmp_path):
    text = """from flask import Flask

app = Flask(__name__)


@app.route("/hello")
def hello():
    return "hello"


@app.route("/item/<key>")
def show(key):
    return load(key)


if FAST:
    def load(key):
        return Item.query.get(key)
else:
    def load(name):
        return Item.query.filter_by(name=name).first()
"""
    root, change = repository(tmp_path, text, lines=[[6, 13]], name="app.py")
    result = prove_change(root, change, Context(root, change))
    assert not result.traces and result.coverage.reached == 2
    # `load` is a candidate target of `show`'s call and no exact caller reaches it: counted, as before, and not
    # located. `hello` calls nothing: no reason (it was "no_operation" until design.md Amendment 21).
    assert result.coverage.unchecked_by_reason == {"unreached": 1}
    assert result.location_reasons == (
        {"path": "app.py", "function": "show", "reason": "call_unresolved", "start_line": 12, "end_line": 13},
    )


def test_function_whose_exact_callee_holds_an_operation_has_no_located_reason(tmp_path):
    # `doTestConnection` holds no operation of its own; its exact callee does, and the trace runs through it. Its
    # second call binds to nothing and names no declaration: no reason.
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  log(1);
  Object result = Helper.readSecret();
  return result;
 }
}""",
        {"Helper.java": "class Helper { public static Object readSecret() { return lookupCredentials(); } }"},
        [[2, 6]],
    )
    result = prove_change(root, change)
    assert result.trace_nodes == ((("Fixture.java", 2, 6), ("Helper.java", 1, 1)),)
    assert not [record for record in result.location_reasons if record["function"] == "doTestConnection"]


ROUTER = """from fastapi import APIRouter

from ..services import jobs as jobs_service

router = APIRouter(prefix="/api/jobs")


@router.get("/{job_id}")
async def get_job(job_id: str) -> dict:
    status = describe(job_id)
    return await jobs_service.get(job_id, status)
"""


def _router(tmp_path, service, extra=None):
    (tmp_path / "routers").mkdir()
    return repository(tmp_path, ROUTER, {"services/jobs.py": service, **(extra or {})}, [[8, 11]], name="routers/jobs.py")


@pytest.mark.parametrize(
    "service,reason",
    [
        # `get` reads a row: the unbound call names a declaration holding an operation.
        ("async def get(job_id, status):\n    return await db.execute('select 1', job_id)\n", "call_unresolved"),
        # Every declaration named `get` was read and none holds an operation, but the calls are bound to nothing: an
        # alias or an import could name a function of another name. No negative is concluded from a name.
        ("def get(job_id, status):\n    return job_id\n", None),
        # No declaration is named `get` or `describe`: the calls are still bound to nothing.
        ("def other():\n    return 1\n", None),
        # The file declaring `get` does not parse: no declaration the prover read holds an operation, so no reason.
        ("def get(job_id, status):\n    return (job_id\n", None),
    ],
)
def test_unbound_call_is_read_by_the_declarations_its_name_names(tmp_path, service, reason):
    root, change = _router(tmp_path, service)
    _assert_located(root, change, reason)


LOOKUP_TWICE = """from fastapi import APIRouter

router = APIRouter(prefix="/api/jobs")


@router.get("/{job_id}")
async def get_job(job_id: str) -> dict:
    return lookup(job_id, 1)


if FAST:
    def lookup(job_id, status):
        return job_id
else:
    def lookup(key, status):
        return status
"""


def test_candidates_without_an_operation_do_not_hide_a_namesake_that_holds_one(tmp_path):
    # The bare call `lookup(job_id, 1)` binds to its two candidates, the two `lookup` of its own file, and neither
    # holds an operation; the `lookup` of another file reads a row and is no candidate of a call without receiver.
    # The call is unresolved, not without operation.
    (tmp_path / "routers").mkdir()
    services = {"services/jobs.py": "async def lookup(job_id, status):\n    return await db.execute('select 1', job_id)\n"}
    root, change = repository(tmp_path, LOOKUP_TWICE, services, [[6, 8]], name="routers/jobs.py")
    _assert_located(root, change, "call_unresolved")


def test_call_unresolved_is_located_beside_a_trace_through_an_exact_callee(tmp_path):
    # `store.fetch()` binds to two candidates and `First.fetch` reads a credential; `Helper.readSecret()` binds
    # exactly to a method that reads one too. The trace runs through the exact callee; the unbound call is still a
    # fact, located (design.md Amendment 21), and the trace producer states the trace before it.
    root, change = repository(
        tmp_path,
        """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  store.fetch();
  Object result = Helper.readSecret();
  return result;
 }
}""",
        {
            "Helper.java": "class Helper { public static Object readSecret() { return lookupCredentials(); } }",
            "First.java": "class First { public Object fetch() { return lookupCredentials(); } }",
            "Second.java": "class Second { public Object fetch() { return 1; } }",
        },
        [[2, 6]],
    )
    result = prove_change(root, change)
    assert result.trace_nodes == ((("Fixture.java", 2, 6), ("Helper.java", 1, 1)),)
    located = {"path": "Fixture.java", "function": "doTestConnection", "reason": "call_unresolved", "start_line": 2, "end_line": 6}
    assert result.location_reasons == (located,)


def test_namesake_holding_an_operation_decides_over_a_name_only_an_unparsed_file_holds(tmp_path):
    # `get` names a declaration that reads a row; `describe` appears only in a file that does not parse. A call
    # bound to nothing whose name holds no operation the prover read does not hide one whose name does.
    root, change = _router(
        tmp_path,
        "async def get(job_id, status):\n    return await db.execute('select 1', job_id)\n",
        {"services/broken.py": "def describe(job_id):\n    return (job_id\n"},
    )
    _assert_located(root, change, "call_unresolved")


EXACT_SUMMARY = """from fastapi import APIRouter

router = APIRouter(prefix="/api/jobs")


@router.get("/{job_id}")
async def get_job(job_id: str) -> dict:
    return summary(job_id)


def summary(job_id):
    return job_id
"""


def test_exact_callee_without_an_operation_is_not_read_by_its_namesakes(tmp_path):
    # `summary(job_id)` binds exactly to the module's own `summary`, which holds no operation and calls nothing.
    # Another file declares a `summary` that reads a row; an exact binding is not read by name: no reason (it was
    # "no_operation" until design.md Amendment 21).
    root, change = repository(
        tmp_path,
        EXACT_SUMMARY,
        {"services/vault.py": "async def summary(job_id):\n    return await db.execute('select 1', job_id)\n"},
        [[6, 8]],
        name="jobs.py",
    )
    _assert_located(root, change, None)


def test_namesake_the_prover_read_but_did_not_map_stays_to_be_read(tmp_path):
    # `describe` is declared only as a method of a TypeScript class, in another language than the call: no
    # declaration of the call's language holds an operation, and the calls are bound to nothing, so no reason.
    root, change = _router(
        tmp_path,
        "def get(job_id, status):\n    return job_id\n",
        {"web/client.ts": "export class Api {\n  describe(id: string) {\n    return id;\n  }\n}\n"},
    )
    _assert_located(root, change, None)


class _UnreadableContext(Context):
    """A file whose text cannot be read at all. (A file the operating system refuses to open stops the symbol
    index before the prover reaches its calls, so the refusal is given here through the shared read.)"""

    def read(self, path):
        if path == "services/secret.py":
            raise _Absent("unreadable")
        return super().read(path)


def test_unread_file_whose_text_is_unknown_could_declare_any_name(tmp_path):
    # Neither `describe` nor `get` names a declaration holding an operation, and a file the prover could not read
    # at all could declare either: the calls are bound to nothing, so no reason is located.
    root, change = _router(
        tmp_path, "def get(job_id, status):\n    return job_id\n", {"services/secret.py": "def describe(job_id):\n    return job_id\n"}
    )
    _assert_located(root, change, None, _UnreadableContext(root, change))


def test_os_refused_file_is_excluded_from_symbol_resolution(tmp_path, monkeypatch):
    readable_source = 'from fastapi import*\napp=FastAPI()\n@app.get("/")\ndef show():\n return helper()\ndef helper(): return 1   \n'
    refused_source = 'def refused_symbol():\n return db.execute("select secret from items")  \n'
    assert len(readable_source.encode()) == 104
    assert len(refused_source.encode()) == 71
    root, change = repository(
        tmp_path,
        readable_source,
        {"z_refused.py": refused_source},
        [[4, 5]],
        name="app.py",
    )
    readable_path = root / "app.py"
    refused_path = root / "z_refused.py"
    original_read_bytes = Path.read_bytes
    read_sizes = {}
    refused_reads = 0

    def refuse_one_file(path):
        nonlocal refused_reads
        if path == refused_path:
            assert read_sizes[readable_path] == 104
            refused_reads += 1
            raise PermissionError("fixture refusal")
        data = original_read_bytes(path)
        if path == readable_path:
            read_sizes[path] = len(data)
        return data

    ctx = Context(root, change)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", refuse_one_file)
        result = prove_change(root, change, ctx)

    assert result.degradations == ({"path": "z_refused.py", "reason": "PermissionError"},)
    assert refused_reads == 2
    assert ctx.symbol_index.by_name["helper"][0].module == "app.py"
    assert "refused_symbol" not in ctx.symbol_index.by_name
    assert result.coverage.resolution_counts["complete_calls"] == 1


@pytest.mark.parametrize(
    "body,located",
    [
        # What the prover failed to find (an entry reaching `helper`) is counted, not located (design.md Amendment 21).
        ("return key", ()),
        # A call bound to nothing whose name names a declaration holding an operation is a fact whether or not an entry
        # reaches the function.
        (
            "return jobs.get(key)",
            ({"path": "app.py", "function": "helper", "reason": "call_unresolved", "start_line": 11, "end_line": 12},),
        ),
    ],
)
def test_touched_function_no_entry_reaches_is_located_only_by_its_unresolved_call(tmp_path, body, located):
    text = """from flask import Flask

app = Flask(__name__)


@app.route("/hello")
def hello():
    return "hello"


def helper(key):
    BODY
"""
    (tmp_path / "services").mkdir()
    services = {"services/jobs.py": "async def get(job_id):\n    return await db.execute('select 1', job_id)\n"}
    root, change = repository(tmp_path, text.replace("BODY", body), services, lines=[[11, 12]], name="app.py")
    result = prove_change(root, change, Context(root, change))
    assert result.coverage.reached == 0 and result.coverage.unchecked_by_reason == {"unreached": 1}
    assert result.location_reasons == located


def _assert_located(root, change, reason, ctx=None):
    result = prove_change(root, change, ctx or Context(root, change))
    assert result.coverage.reached == 1 and not result.traces
    located = [record["reason"] for record in result.location_reasons if record["function"] == "get_job"]
    assert located == ([reason] if reason else [])


def test_member_call_named_with_a_non_ascii_letter_is_read_by_its_declarations(tmp_path):
    # A Python member call binds to nothing; its name names one declaration, and that one reads a row. The name the
    # prover looks up is the one the symbol index keys, first letter included.
    files, lines, function = _python(f"return await jobs_service.{UEBERSICHT}(job_id)", _reads(UEBERSICHT))
    assert _located(tmp_path, files, lines, function) == ["call_unresolved"]


UEBERSICHT = "\u00fcbersicht"
AENDERN = "\u00e4ndern"
ECLAIR = "\u00e9clair"
FIND_LIGATURE = "\ufb01nd"
ROUTED = """from fastapi import APIRouter

from ..services import jobs as jobs_service

router = APIRouter(prefix="/api/jobs")


@router.get("/{job_id}")
async def get_job(job_id: str) -> dict:
    BODY
"""
JOB_SERVICE = "class JobService:\n    async def get(self, job_id):\n        return await db.execute('select 1', job_id)\n"
LOADER = "export async function loader() {\n  BODY\n}\n"
PRIVATE_QUERY = "export class K {\n  #p(id) {\n    return db.query('select 1', id);\n  }\n}\n"
STAPLER = "class X extends Descriptor<Thing> {\n public Object doSubmit() {\n  BODY\n }\n}"
EDITOR = "<?php class Editor extends Controller { public function store($id) { return BODY; } }"
TWO_SAVERS = "<?php class First { public function load($id) { Product::save(); } } class Second { public function load($id) { return 1; } }"


TWO_LOADS = "\n\nif FAST:\n    def load(key):\n        return key\nelse:\n    def load(key, status):\n        return status\n"


def _reads(name):
    return f"async def {name}(job_id):\n    return await db.execute('select 1', job_id)\n"


def _keeps(name):
    return f"def {name}(job_id):\n    return job_id\n"


def _queries(name):
    return f"export function {name}(id) {{\n  return db.query('select 1', id);\n}}\n"


def _secret(cls, name, holds=True):
    return f"class {cls} {{ public Object {name}(int x) {{ return {'lookupCredentials()' if holds else '1'}; }} }}"


def _saves(name):
    return f"<?php function {name}($id) {{ Product::save(); }}"


def _python(body, service, tail=""):
    return {"routers/jobs.py": ROUTED.replace("BODY", body) + tail, "services/jobs.py": service}, [[8, 11]], "get_job"


def _remix(suffix, body, service):
    return {f"app/routes/items.{suffix}": LOADER.replace("BODY", body), f"app/jobs.{suffix}": service}, [[1, 3]], "loader"


def _stapler(body, *classes):
    files = {"Fixture.java": STAPLER.replace("BODY", body), **{f"{text.split()[1]}.java": text for text in classes}}
    return files, [[2, 4]], "doSubmit"


def _laravel(body, helpers):
    routes = "<?php Route::post('/items', [Editor::class, 'store']);"
    return {"Editor.php": EDITOR.replace("BODY", body), "routes/web.php": routes, "helpers.php": helpers}, [[1, 1]], "store"


def _located(tmp_path, files, lines, function):
    """The reasons located for `function` of the first file, whose lines the change touches; an entry reaches it."""
    changed, *others = files
    for path in files:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(tmp_path, files[changed], {path: files[path] for path in others}, lines, name=changed)
    result = prove_change(root, change, Context(root, change))
    assert result.coverage.reached == 1 and not result.traces
    return [record["reason"] for record in result.location_reasons if record["function"] == function]


NAME_FORMS = [
    # Python: a member call never binds, so its last name is read; neither does a bare call to another file's function.
    pytest.param(
        *_python(f"return await jobs_service.{UEBERSICHT}(job_id)", _reads(UEBERSICHT)), "call_unresolved", id="py-member-non-ascii"
    ),
    pytest.param(*_python(f"return await {UEBERSICHT}(job_id)", _reads(UEBERSICHT)), "call_unresolved", id="py-bare-non-ascii"),
    pytest.param(*_python("return await jobs_service . get (job_id)", _reads("get")), "call_unresolved", id="py-spaced-member"),
    # Python reads identifiers in NFKC: `find` and its spelling with the fi ligature are one name; the index keys the text.
    pytest.param(*_python("return await jobs_service.find(job_id)", _reads(FIND_LIGATURE)), "call_unresolved", id="py-nfkc"),
    # A call on a call's result: the IR names it after the inner call (`JobService`), so it names no declaration the
    # prover can read; the inner call is still read by its own name.
    pytest.param(*_python("return await JobService().get(job_id)", JOB_SERVICE), None, id="py-call-result"),
    pytest.param(*_python("return await JobService ().get(job_id)", JOB_SERVICE), None, id="py-call-result-spaced"),
    pytest.param(*_python("return load(job_id).strip()", _reads("load")), "call_unresolved", id="py-call-result-inner-read"),
    # The inner call binds exactly to `repo` of its own file, which holds no operation; the call on its result is still
    # unknown, not bound to `repo`.
    pytest.param(
        *_python("return await repo().get(job_id)", _reads("get"), "\n\ndef repo():\n    return Store()\n"), None, id="py-call-result-exact"
    ),
    # A call whose argument is another call is no call on a call's result: both are read.
    pytest.param(*_python("return lookup(describe(job_id))", _reads("lookup")), "call_unresolved", id="py-nested-calls"),
    # Calls are read with their own resolution, in order: on one line an exact call to the module's `summary`, which
    # holds no operation, and a member call bound to nothing whose name reads a row.
    pytest.param(
        *_python("return summary(job_id) or jobs_service.get(job_id)", _reads("get"), "\n\ndef summary(job_id):\n    return job_id\n"),
        "call_unresolved",
        id="py-exact-and-unbound-on-one-line",
    ),
    # The same name on two lines is no call on a call's result: with the module's two `load`, the first call's one
    # argument binds it exactly to `load(key)`, the second's three to neither, and the service's `load` reads a row.
    pytest.param(
        *_python("first = load(job_id)\n    return load(first, 1, 2)", _reads("load"), TWO_LOADS),
        "call_unresolved",
        id="py-same-name-two-lines-arity",
    ),
    # On one line, the IR names the call on `load(job_id)`'s result after `load`; it binds to both of the module's
    # `load` while the inner call binds exactly to one. The outer call is not `load`: no reason, though a `load` reads.
    pytest.param(*_python("return load(job_id).strip()", _reads("load"), TWO_LOADS), None, id="py-call-result-shared-name"),
    # The same name on one line with two receivers: `this.fetch` binds exactly to the class's own `fetch`, `store.fetch`
    # to two candidates, one of which reads a credential.
    pytest.param(
        {
            "Fixture.java": STAPLER.replace("BODY", "return this.fetch(1) + store.fetch(1);").replace(
                " }\n}", " }\n private Object fetch(int x) {\n  return x;\n }\n}"
            ),
            "First.java": _secret("First", "fetch"),
        },
        [[2, 4]],
        "doSubmit",
        "call_unresolved",
        id="java-this-and-field-on-one-line",
    ),
    # `load(load(...))`: the IR orders the inner call first, so the outer one, which might be a call on its result, is
    # read by no name. The inner one, with three arguments, binds to neither of the module's two `load`s, and the
    # service's `load` reads a row.
    pytest.param(
        *_python(
            "return load(load(job_id, 1, 2))",
            "async def load(job_id, status, mode):\n    return await db.execute('select 1', job_id)\n",
            "\n\nif FAST:\n    def load(key):\n        return key\nelse:\n    def load(key, status):\n        return status\n",
        ),
        "call_unresolved",
        id="py-same-name-nested-arity",
    ),
    # A computed callee names no declaration.
    pytest.param(*_python("return await handlers[0](job_id)", _reads("get")), None, id="py-computed"),
    # Two calls with one name on one line, each on its own receiver, are two readable calls; so are calls on two lines.
    # A Python member call binds to nothing, so a `get` without an operation leaves no reason; neither does a call bound
    # exactly to a function without one (Java's only `fetch`, the module's own `lookup`). Until design.md Amendment 21
    # the last two read "no_operation".
    pytest.param(*_python("return jobs_service.get(job_id) or jobs_service.get(job_id)", _keeps("get")), None, id="py-same-name-receivers"),
    pytest.param(
        *_stapler("return store.fetch(1) + store.fetch(2);", _secret("Store", "fetch", holds=False)),
        None,
        id="java-same-name-receivers",
    ),
    pytest.param(
        *_python("first = lookup(job_id)\n    return lookup(first)", _keeps("other"), "\n\ndef lookup(key):\n    return key\n"),
        None,
        id="py-same-name-two-lines",
    ),
    # JavaScript and TypeScript: the member chain's last name, through optional chaining and type arguments.
    pytest.param(*_remix("ts", f"return jobs.{UEBERSICHT}(requestId);", _queries(UEBERSICHT)), "call_unresolved", id="ts-member-non-ascii"),
    pytest.param(
        *_remix("ts", f"return jobs.{UEBERSICHT}<string>(requestId);", _queries(UEBERSICHT)), "call_unresolved", id="ts-type-arguments"
    ),
    pytest.param(*_remix("js", f"return jobs?.{ECLAIR}(requestId);", _queries(ECLAIR)), "call_unresolved", id="js-optional-chain"),
    pytest.param(*_remix("js", "return jobs.$load(requestId);", _queries("$load")), "call_unresolved", id="js-dollar-name"),
    # The index names no private method (`#p`), and `makeJobs().name(...)` is named after the inner call.
    pytest.param(*_remix("js", "return this.#p(requestId);", PRIVATE_QUERY), None, id="js-private-name"),
    pytest.param(*_remix("js", f"return makeJobs().{UEBERSICHT}(requestId);", _queries(UEBERSICHT)), None, id="js-call-result"),
    # Java: the IR names the method itself, with or without receiver and type arguments.
    pytest.param(*_stapler(f"return {AENDERN}(1);", _secret("Helper", AENDERN)), "call_unresolved", id="java-bare-non-ascii"),
    pytest.param(
        *_stapler(f"return store.<Object>{AENDERN}(1);", _secret("First", AENDERN), _secret("Second", AENDERN, holds=False)),
        "call_unresolved",
        id="java-type-arguments-two-candidates",
    ),
    pytest.param(*_stapler("return this.$load(1);", _secret("Base", "$load")), "call_unresolved", id="java-dollar-name"),
    # PHP: `->` and `::` calls are named by the method; function and method names ignore ASCII case; a variable names none.
    pytest.param(*_laravel(f"{UEBERSICHT}($id)", _saves(UEBERSICHT)), "call_unresolved", id="php-bare-non-ascii"),
    pytest.param(*_laravel("GETJOB($id)", _saves("getJob")), "call_unresolved", id="php-case"),
    # Two spellings of one PHP name: the one that saves is read with the other.
    pytest.param(
        {**_laravel("getjob($id)", _saves("GETJOB"))[0], "other.php": "<?php function getJob($id) { return 1; }"},
        [[1, 1]],
        "store",
        "call_unresolved",
        id="php-case-two-spellings",
    ),
    pytest.param(*_laravel("$this->repo->load($id)", TWO_SAVERS), "call_unresolved", id="php-arrow"),
    pytest.param(*_laravel("Store::load($id)", TWO_SAVERS), "call_unresolved", id="php-scope"),
    pytest.param(*_laravel("$fn($id)", _saves("load")), None, id="php-variable"),
    # A declaration in a file that does not parse holds no operation the prover read: no reason.
    pytest.param(
        *_python("return await jobs_service.find(job_id)", f"def {FIND_LIGATURE}(job_id):\n    return (job_id\n"),
        None,
        id="py-nfkc-unparsed",
    ),
    pytest.param(
        *_remix("js", "return jobs.$load(requestId);", "export function $load(id) {\n  return (id;\n}\n"),
        None,
        id="js-dollar-name-unparsed",
    ),
    pytest.param(*_laravel("GETJOB($id)", "<?php function getJob($id) { Product::save( }"), None, id="php-case-unparsed"),
]


@pytest.mark.parametrize("files,lines,function,reason", NAME_FORMS)
def test_unbound_call_is_read_by_the_name_the_symbol_index_keys(tmp_path, files, lines, function, reason):
    assert _located(tmp_path, files, lines, function) == ([reason] if reason else [])


# ---- design.md Amendment 21: on any path shape, only a call that names an operation is located ----
#
# Until Amendment 21, the shapes marked "no_operation" below located that reason (Amendment 20: nothing on a path from
# the function left unread). What the prover failed to find is no longer located; each shape locates nothing, except
# a call bound to nothing whose name names a declaration, in the calling language family, holding an operation.


def _with(spec, extra):
    files, lines, function = spec
    return {**files, **extra}, lines, function


def _two_hops(load):
    return f"\n\ndef summary(job_id):\n    return load(job_id)\n\n\ndef load(job_id):\n    return {load}\n"


API_CLASS = "\nclass Api {\n  fetch(id: number) {\n    return id;\n  }\n}\n"
NEW_LOADER = "export class Loader {\n  constructor(id) {\n    this.rows = db.query('select 1', id);\n  }\n}\n"
PY_LOADER = "class Loader:\n    def __init__(self, job_id):\n        self.rows = db.execute('select 1', job_id)\n"

PATHS = [
    # No call at all: nothing to resolve.
    pytest.param(*_python("return {'id': job_id}", _keeps("other")), None, id="no-calls"),  # was "no_operation"
    # Every call bound exactly to a function that holds no operation and calls nothing.
    pytest.param(
        *_python("return summary(job_id)", _keeps("other"), "\n\ndef summary(job_id):\n    return job_id\n"),
        None,  # was "no_operation"
        id="exact-without-operation",
    ),
    # Two exact hops: paths stop at a touched function's direct callees, so no trace reaches `load`'s operation,
    # and the operation is recognised. No reason.
    pytest.param(
        *_python("return summary(job_id)", _keeps("other"), _two_hops("db.execute('select 1', job_id)")), None, id="operation-two-hops-away"
    ),
    # Three exact hops: `readSecret` reads a credential through a call bound exactly to its class's own method.
    pytest.param(
        *_with(
            _stapler("return Helper.relay(1);"),
            {
                "Helper.java": "class Helper { public static Object relay(int x) { return Vault.readSecret(x); } }",
                "Vault.java": (
                    "class Vault { public static Object readSecret(int x) { return lookupCredentials(x); }"
                    " public static Object lookupCredentials(int x) { return x; } }"
                ),
            },
        ),
        None,
        id="operation-two-exact-hops-away",
    ),
    # Two exact hops, then a call bound to nothing.
    pytest.param(
        *_python("return summary(job_id)", _keeps("other"), _two_hops("jobs_service.get(job_id)")), None, id="unbound-two-hops-away"
    ),
    # Two exact hops and nothing on the way: no operation on any path.
    pytest.param(
        *_python("return summary(job_id)", _keeps("other"), _two_hops("job_id")), None, id="two-hops-without-operation"
    ),  # was "no_operation"
    # Two functions calling each other exactly, neither holding an operation: the walk ends.
    pytest.param(
        *_python("return ping(job_id)", _keeps("other"), "\n\ndef ping(n):\n    return pong(n)\n\n\ndef pong(n):\n    return ping(n)\n"),
        None,  # was "no_operation"
        id="exact-cycle",
    ),
    # The exact target is declared twice in its file with the same parameters, and the prover keeps the last body:
    # the first calls something bound to nothing.
    pytest.param(
        *_python(
            "return load(job_id)",
            _keeps("other"),
            "\n\nif FAST:\n    def load(key):\n        return jobs_service.get(key)\nelse:\n    def load(key):\n        return key\n",
        ),
        None,
        id="exact-target-named-twice",
    ),
    # The IR names the call on `repo()`'s result after `repo`, and it binds exactly to `repo`: the call is read by no
    # name, so it is no exact call.
    pytest.param(
        *_python("return await repo().get(job_id)", _keeps("other"), "\n\ndef repo():\n    return STORE\n"),
        None,
        id="call-result-bound-to-inner",
    ),
    # A Java call bound exactly to the project's only `fetch`, a PHP method: a function of another language.
    pytest.param(
        *_with(_stapler("return store.fetch(1);"), {"Store.php": "<?php class Store { public function fetch($x) { return 1; } }"}),
        None,
        id="exact-target-in-another-language",
    ),
    # A bare TypeScript call bound exactly to its file's class method, which the IR maps as an anonymous function.
    pytest.param(
        {"app/routes/items.ts": LOADER.replace("BODY", "return fetch(1);") + API_CLASS, "app/jobs.ts": "export const x = 1;\n"},
        [[1, 3]],
        "loader",
        None,
        id="exact-target-not-mapped",
    ),
    # Constructors: `new C()` is a call the IR lists in no function; Python's `C()` is a call bound to nothing.
    pytest.param(
        *_with(_stapler("return new Loader(1);"), {"Loader.java": "class Loader { Loader(int x) { lookupCredentials(); } }"}),
        None,
        id="java-new",
    ),
    pytest.param(
        *_laravel("new Loader($id)", "<?php class Loader { public function __construct($id) { Product::save(); } }"), None, id="php-new"
    ),
    pytest.param(*_remix("js", "return new Loader(requestId).rows;", NEW_LOADER), None, id="js-new"),
    pytest.param(*_remix("ts", "return new Loader(requestId).rows;", NEW_LOADER), None, id="ts-new"),
    pytest.param(*_python("return Loader(job_id).rows", PY_LOADER), None, id="py-constructor"),
    # A constructor call in another method that starts on the asked method's line is not the asked method's.
    pytest.param(
        {
            "Editor.php": EDITOR.replace("BODY", "1").replace(" } }", " } public function other($id) {\n  return new Loader($id);\n} }"),
            "routes/web.php": "<?php Route::post('/items', [Editor::class, 'store']);",
            "Loader.php": "<?php class Loader { public function __construct($id) { Product::save(); } }",
        },
        [[1, 1]],
        "store",
        None,  # was "no_operation"
        id="constructor-in-another-method-on-the-line",
    ),
    # A namesake in JavaScript holds an operation for a TypeScript call: the two languages are one.
    pytest.param(
        {"app/routes/items.ts": LOADER.replace("BODY", "return getRow(requestId);"), "app/jobs.js": _queries("getRow")},
        [[1, 3]],
        "loader",
        "call_unresolved",
        id="ts-calls-js",
    ),
]


@pytest.mark.parametrize("files,lines,function,reason", PATHS)
def test_only_a_call_that_names_an_operation_is_located_on_any_path(tmp_path, files, lines, function, reason):
    assert _located(tmp_path, files, lines, function) == ([reason] if reason else [])


HELPER_REACHED = """from flask import Flask

app = Flask(__name__)


@app.route("/item/<key>")
def show(key):
    return describe(key) or store.load(key)


def describe(key):
    return store.load(key)


def load(name):
    return Item.query.get(name)
"""


def test_touched_helper_an_entry_reaches_is_read_itself(tmp_path):
    # Only the helper is touched; the route that reaches it exactly is not. Both call `store.load`, bound to nothing,
    # and `load` reads a row: the helper is read, the route is not.
    root, change = repository(tmp_path, HELPER_REACHED, lines=[[11, 12]], name="app.py")
    result = prove_change(root, change, Context(root, change))
    assert result.coverage.reached == 1 and not result.traces
    assert result.location_reasons == (
        {"path": "app.py", "function": "describe", "reason": "call_unresolved", "start_line": 11, "end_line": 12},
    )


def test_each_language_reads_names_by_its_own_key_in_one_change(tmp_path):
    # A PHP call and a Python call in one change: `GETJOB` names PHP's `getJob`, and `find` names Python's spelling with the fi ligature.
    files, lines, _ = _laravel("GETJOB($id)", _saves("getJob"))
    python, python_lines, _ = _python("return await jobs_service.find(job_id)", _reads(FIND_LIGATURE))
    (tmp_path / "routers").mkdir()
    (tmp_path / "services").mkdir()
    (tmp_path / "routes").mkdir()
    changed, *others = files
    root, change = repository(tmp_path, files[changed], {**{path: files[path] for path in others}, **python}, lines, name=changed)
    change["files"].append({"path": "routers/jobs.py", "head_lines": python_lines})
    result = prove_change(root, change, Context(root, change))
    located = {(record["function"], record["reason"]) for record in result.location_reasons}
    assert located == {("store", "call_unresolved"), ("get_job", "call_unresolved")}


OWN_OPERATION = """from flask import Flask

app = Flask(__name__)

if FAST:
    def load(key):
        return Item.query.get(key)
else:
    def load(name):
        return Item.query.filter_by(name=name).first()


@app.route("/item/<key>")
def show(key):
    row = Item.query.get(key)
    return load(key) or row
"""


def test_function_holding_an_operation_of_its_own_is_located_beside_its_trace(tmp_path):
    # `show` reads a row itself, so its trace is the answer; its call to the two `load`, bound to no single target while
    # both read a row, is still a fact and located (design.md Amendment 21). The trace producer states the trace.
    root, change = repository(tmp_path, OWN_OPERATION, lines=[[13, 16]], name="app.py")
    result = prove_change(root, change, Context(root, change))
    assert result.trace_nodes and all(nodes == (("app.py", 14, 16),) for nodes in result.trace_nodes)
    assert result.location_reasons == (
        {"path": "app.py", "function": "show", "reason": "call_unresolved", "start_line": 14, "end_line": 16},
    )


class _IrFailsContext(Context):
    """A file whose text reads but whose IR cannot be built: the symbol index still holds its declarations."""

    def ir(self, path):
        if path == "Store.java":
            raise RuntimeError("no IR")
        return super().ir(path)


def test_exact_target_in_a_file_the_prover_could_not_read_leaves_no_reason(tmp_path):
    files, lines, _ = _stapler("return store.fetch(1);", _secret("Store", "fetch", holds=False))
    root, change = repository(tmp_path, files["Fixture.java"], {"Store.java": files["Store.java"]}, lines)
    result = prove_change(root, change, _IrFailsContext(root, change))
    assert {"path": "Store.java", "reason": "RuntimeError"} in result.degradations
    assert result.coverage.reached == 1 and result.coverage.resolution_counts["complete_calls"] == 1
    assert not [record for record in result.location_reasons if record["function"] == "doSubmit"]
