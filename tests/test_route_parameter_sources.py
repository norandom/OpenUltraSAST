"""Route-handler parameters as taint sources and the access-control names of the diagnosis (dspy-driver task 4.4 a).

design.md Amendment 18: in the Joern taint question the parameters of a route handler the graph recognises count as
sources, call depth stays 0, and the parameters of any other function still do not. Which calls register a route
handler is data: shared registrars come from `ruleset/semantic/*.toml`, while FastAPI registrars live in the hunter
producer's own table. The hunter merges them into its question, and the query decides from the graph whether a
function was registered by one of them. These tests need no engine: the engine side is in
`test_hunt_annotations_image.py`.

Only the hunter's question is sent the registrars (`hunt/annotations/shared._requests`). `model/taint.request_params`
is what the scan, the trace runner and the measurements send, and it is unchanged by this task: the design's Non-Goals
keep the scan path as it was, and Amendment 18 (1) covers the hunter's Joern taint question only.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from openultrasast.cpg import backend as cpg_backend
from openultrasast.hunt.annotations import cache_key, shared
from openultrasast.hunt.annotations.asked_subject import _Asked
from openultrasast.hunt.annotations.route_registrars import (
    DEFAULT_ROUTE_REGISTRARS,
    RouteRegistrarLoadError,
    load_route_registrars,
)
from openultrasast.model import scan
from openultrasast.model.regions import ScanRegion
from openultrasast.model.specs import TaintSpec, dominance_specs, taint_specs
from openultrasast.model.taint import request_params
from openultrasast.semantic.facts import FactLoadError, load_facts

FASTAPI_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "api_route")
FLASK_VERBS = ("route", "get", "post", "put", "patch", "delete")


def test_the_shared_python_path_spec_keeps_only_the_shared_flask_route_facts():
    spec = taint_specs(language="python")["path"]
    expected = {f"flask.{owner}.{verb}" for owner in ("Flask", "Blueprint") for verb in FLASK_VERBS}
    assert set(spec.route_registrars) == expected
    assert list(spec.route_registrars) == sorted(spec.route_registrars), "one order, so one spec digest"


@pytest.mark.parametrize("language", ["javascript", "typescript", "php", "java", "c"])
def test_no_other_language_gains_route_parameter_sources(language):
    # Express and Fastify handlers already read the request through accessor sources (`req.query`); the diagnosis
    # names no TypeScript handler whose request data arrives otherwise.
    assert all(spec.route_registrars == () for spec in taint_specs(language=language).values())


def _asked(name: str = "create_source", path: str = "api/routers/sources.py") -> _Asked:
    return _Asked(path=path, name=name, start=1, end=9, spans=((1, 9),))


def _producer_taint(spec: TaintSpec, asked: _Asked | None = None, *, language: str = "python") -> dict[str, object]:
    return dict(
        shared._requests(
            spec,
            dominance_specs(language=language)["access_control"],
            asked or _asked(path="api/routers/sources.py" if language == "python" else "app.js"),
            language=language,
        )["taint"]
    )


def test_the_hunters_taint_question_is_sent_the_registrars_at_call_depth_zero_without_parameter_sources():
    spec = taint_specs(language="python")["path"]
    params = _producer_taint(spec)
    expected = {f"fastapi.{owner}.{verb}" for owner in ("FastAPI", "APIRouter") for verb in FASTAPI_VERBS}
    expected |= set(spec.route_registrars)
    assert set(params["routeRegistrars"]) == expected
    assert params["parameterSources"] == "false"
    assert params["callDepth"] == "0"
    assert cpg_backend._render(params["routeRegistrars"]).split(",") == sorted(expected)
    # Apart from the registrars, the hunter asks what the arbiter's own parameter function builds.
    assert {key: value for key, value in params.items() if key != "routeRegistrars"} == request_params(
        spec, function="create_source", file="api/routers/sources.py", trace=True
    )


def test_the_producer_table_is_language_scoped():
    javascript = taint_specs(language="javascript")["path"]
    assert _producer_taint(javascript, language="javascript")["routeRegistrars"] == ()


def _head_taint_params(
    spec: TaintSpec,
    *,
    function: str,
    file: str,
    parameter_sources: bool,
    call_depth: int,
    hook_callbacks: str,
    field_parameter_sources: bool,
) -> dict[str, object]:
    """`model/taint.request_params` as it was before task 4.4, written out: the scan's question must stay this one."""
    return {
        "sources": spec.sources,
        "sinks": spec.sinks,
        "sanitizers": spec.sanitizers,
        "function": function,
        "file": file,
        "parameterSources": "true" if parameter_sources else "false",
        "fieldParameterSources": "true" if field_parameter_sources else "false",
        "callDepth": str(call_depth),
        "boundedSinks": spec.bounded_sinks,
        "hookCallbacks": hook_callbacks,
        "dispatchApply": spec.dispatch_apply,
        "dispatchValue": spec.dispatch_value,
        "fixedOrigin": "true" if spec.fixed_origin else "false",
        "originAnchors": spec.origin_anchors,
        "quotedSanitizers": spec.quoted_sanitizers,
        "guards": spec.guards,
    }


def test_the_scans_taint_question_is_unchanged_and_carries_no_registrars():
    # Built the way the scan builds it (`scan._grouped`): a route the mapper found, a helper, and a file-level fallback.
    spec = taint_specs(language="python")["path"]
    assert spec.route_registrars, "the shared spec carries Flask; only the hunter's question may send registrars"
    regions = {
        "route": ScanRegion("app.py", "create_source", "python", ("path",), 1.0, "entry_point", entry_kind="route"),
        "helper": ScanRegion("app.py", "helper", "python", ("path",), 0.5, "entry_point", entry_kind="function"),
        "file": ScanRegion("app.py", None, "python", ("path",), 0.1, "file_fallback"),
    }
    grouped = scan._grouped([(rid, region, spec) for rid, region in regions.items()], hook_callbacks="h:f")
    assert set(grouped) == {"taint"}
    for rid, region in regions.items():
        sent = dict(grouped["taint"][rid])
        assert "routeRegistrars" not in sent, rid
        entry = scan._is_entry_point(region)
        assert sent == _head_taint_params(
            spec,
            function=region.function or "",
            file=region.path,
            parameter_sources=scan._parameters_are_input(region),
            call_depth=scan.ENTRY_POINT_CALL_DEPTH if entry else 0,
            hook_callbacks="h:f",
            field_parameter_sources=entry,
        ), rid


@pytest.mark.parametrize("language", ["python", "javascript", "typescript", "php", "java", "c"])
def test_no_caller_of_the_arbiters_parameter_function_sends_the_registrars(language):
    # The scan, `benchmarks/learn/engine_trace.py` and the measurement scripts all call `request_params`.
    for spec in taint_specs(language=language).values():
        assert "routeRegistrars" not in request_params(spec, function="f", file="a.py", trace=True)
        assert "routeRegistrars" not in request_params(spec, parameter_sources=True, call_depth=3, hook_callbacks="h:f")


def test_the_single_request_form_of_the_taint_query_declares_the_registrars():
    # The backend drops a parameter the script does not declare (`_declared_params`), and the producer asks the
    # single-request form: undeclared, the registrars would never reach the query and no route would be recognised.
    declared = cpg_backend._declared_exec_params((cpg_backend.QUERIES_DIR / "taint.sc").read_text(encoding="utf-8"))
    assert "routeRegistrars" in declared


def test_the_route_facts_are_framework_priors():
    python = load_facts().for_language("python")
    assert {fact.framework for fact in python.routes} == {"flask"}
    assert load_facts(priors="off").for_language("python").routes == ()
    assert {fact.framework for fact in load_facts(priors=frozenset({"flask"})).for_language("python").routes} == {"flask"}
    assert load_facts().for_language("typescript").routes == ()


def test_the_producer_table_holds_fastapi_registrars_outside_the_shared_facts():
    expected = {f"fastapi.{owner}.{verb}" for owner in ("FastAPI", "APIRouter") for verb in FASTAPI_VERBS}
    assert set(load_route_registrars()["python"]) == expected


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ('version = "1"\n', "no route rows"),
        ('[[route]]\nlanguage = "python"\nregistrars = []\n', "no registrars"),
        ('[[route]]\nlanguage = "python"\nregistrars = ["route"]\n', "package.Class.method"),
    ],
)
def test_a_malformed_producer_route_table_is_refused(tmp_path, body, said):
    table = tmp_path / "route_registrars.toml"
    table.write_text(body, encoding="utf-8")
    with pytest.raises(RouteRegistrarLoadError, match=said):
        load_route_registrars(table)


def _facts_dir(tmp_path: Path, route: str) -> Path:
    directory = tmp_path / "semantic"
    directory.mkdir()
    (directory / "python.toml").write_text(f'version = "1"\nlanguage = "python"\n\n[[route]]\n{route}\n', encoding="utf-8")
    return directory


@pytest.mark.parametrize(
    ("route", "said"),
    [
        ('id = "r"\nregistrars = []', "no registrars"),
        ('registrars = ["flask.Flask.route"]', "missing id"),
        ('id = "r"\nregistrars = ["route"]', "package.Class.method"),
        ('id = "r"\nregistrars = ["Flask.route"]', "package.Class.method"),
        ('id = "r"\nregistrars = ["flask.Flask.route"]\nframework = "no-such-framework"', ""),
    ],
)
def test_a_malformed_route_fact_is_refused(tmp_path, route, said):
    with pytest.raises((FactLoadError, ValueError), match=said or None):
        load_facts(_facts_dir(tmp_path, route))


def test_a_route_fact_loads_with_its_registrars(tmp_path):
    facts = load_facts(_facts_dir(tmp_path, 'id = "r"\nframework = "flask"\nregistrars = ["flask.Flask.route", "flask.Blueprint.route"]'))
    (fact,) = facts.routes
    assert (fact.id, fact.language, fact.framework) == ("r", "python", "flask")
    assert fact.registrars == ("flask.Flask.route", "flask.Blueprint.route")


def test_the_lookups_of_the_diagnosis_are_not_access_control_operations():
    # design.md Amendment 19 (dspy-driver): `session.get`, `session.exec` and `fetchrow` match by substring in the
    # shared spec (a Flask `session.get("key")` would count as a database read) and are not added.
    spec = dominance_specs(language="python")["access_control"]
    assert not {"session.get", "session.exec", "fetchrow"} & set(spec.operations)


def test_this_change_is_a_new_cache_key_for_every_stored_taint_row():
    # The key names the spec, the parameters and the query file by digest (`cache_key._question`). A row stored before
    # this change was asked with a spec and parameters that carried no registrars, so neither digest can match.
    # The query file: `test_hunt_annotations_cache_key.test_a_changed_query_digest_is_a_miss` shows an edited
    # `taint.sc` is a miss, and this change edits it.
    spec = taint_specs(language="python")["path"]
    before = dataclasses.replace(spec, route_registrars=())
    params_before = request_params(before, function="f", file="a.py", trace=True)
    now = cache_key._question("path", "taint", spec, _producer_taint(spec, _asked("f", "a.py")), cpg_backend.QUERIES_DIR)
    then = cache_key._question("path", "taint", before, params_before, cpg_backend.QUERIES_DIR)
    assert now["spec_digest"] != then["spec_digest"]
    assert now["params_digest"] != then["params_digest"]
    # A language with no route facts is voided too: its spec gained the (empty) field.
    typescript = taint_specs(language="typescript")["path"]
    fields = {field.name for field in dataclasses.fields(typescript)}
    assert "route_registrars" in fields


def test_an_edited_producer_registrar_is_a_new_params_digest_in_the_hunters_cache_key(tmp_path, monkeypatch):
    edited = tmp_path / "route_registrars.toml"
    text = DEFAULT_ROUTE_REGISTRARS.read_text(encoding="utf-8")
    assert text.count('"fastapi.FastAPI.get"') == 1
    edited.write_text(text.replace('"fastapi.FastAPI.get"', '"fastapi.FastAPI.trace"'), encoding="utf-8")
    spec = taint_specs(language="python")["path"]
    sent_before = _producer_taint(spec)
    monkeypatch.setattr(shared, "load_route_registrars", lambda: load_route_registrars(edited))
    sent_after = _producer_taint(spec)
    assert {key for key in sent_before if sent_before[key] != sent_after[key]} == {"routeRegistrars"}
    before = cache_key._question("path", "taint", spec, sent_before, cpg_backend.QUERIES_DIR)
    after = cache_key._question("path", "taint", spec, sent_after, cpg_backend.QUERIES_DIR)
    assert before["params_digest"] != after["params_digest"]
    assert before["query_digest"] == after["query_digest"]
