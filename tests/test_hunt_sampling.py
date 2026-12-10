"""Three answers and a vote (task 3.1): distinct samples through DSPy's cache, the answer store, the vote, the probe.

The scripted model is a real `dspy.LM` over a recording engine, with DSPy's own response cache switched on (a fresh
memory cache per test). The engine stands for a sampling provider: every request that reaches it is a new sample.
What returns one answer for identical requests is DSPy's cache, as in a real run; so a missing sample index makes the
engine see one request and the three answers equal, and the tests below fail. No test reaches a network: sockets are
blocked and an attempt fails the test (`no_network`).
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
import tempfile
from pathlib import Path

import pytest

dspy = pytest.importorskip("dspy")
import pydantic  # noqa: E402
from dspy._vendor.lm15.serde import request_to_dict  # noqa: E402
from dspy.clients.cache import Cache  # noqa: E402
from dspy.clients.execution import PreparedCall, _canonical  # noqa: E402
from dspy.utils.exceptions import LMServerError  # noqa: E402
from hunt_sampling_fixtures import ScriptedEngine, no_network  # noqa: E402, F401  (no_network: an autouse fixture)

from openultrasast.hunt import program as hp  # noqa: E402
from openultrasast.hunt import runner, sampling, sampling_request  # noqa: E402
from openultrasast.hunt.annotations import ANSWER_CACHE_PREFIX  # noqa: E402
from openultrasast.memory import FileStore  # noqa: E402

MODEL = "openai/deepseek-flash"  # a priced model id, so the runner's meter can price the scripted usage

CHANGE = {"id": "c1", "kind": "vulnerability", "path": "app.py", "function": "second", "family": "path"}
ROWS = [
    {
        "change_id": "c1",
        "path": "app.py",
        "line": 5,
        "feature.diff.hunks": [[5, 6]],
        "feature.source.function": "second",
        "feature.source.span": [5, 7],
        "feature.trace.trace": ["entry: GET /files\n  open(name) at app.py:6, guards required: none"],
        "provenance.trace.ok": True,
        "feature.joern.flows": ["source request.args at app.py:5 -> sink open at app.py:6"],
        "feature.joern.dominance": [],
        "provenance.joern.ok": True,
        "feature.taxonomy.families": [{"id": "path", "definition": "a request names a file the code opens"}],
    }
]
TEXT = {"app.py": ["def first():", "    pass", "", "", "def second(name):", "    return open(name).read()", ""]}


def _answer(*locations):
    findings = [{"path": path, "line": line, "family": family} for path, line, family in locations]
    return f"[[ ## findings ## ]]\n{json.dumps(findings)}\n\n[[ ## completed ## ]]"


@pytest.fixture(autouse=True)
def fresh_dspy_cache(monkeypatch):
    """DSPy's response cache on, in memory, empty: the cache that would return one answer three times."""
    monkeypatch.setattr(dspy, "cache", Cache(False, True, None))


def _lm(engine, model=MODEL, **settings):
    return dspy.LM(model, **{"engine": engine, "cache": True, "temperature": 0.0, "max_tokens": 512, "num_retries": 0, **settings})


def _inputs(program, rows=ROWS):
    return hp.render_rows(CHANGE, rows, TEXT, mask=program.mask)


def _ask(engine, program, inputs, store, *, k=3, model=MODEL, model_version=None, checkout=None, **settings):
    with dspy.context(lm=_lm(engine, model, **settings), adapter=dspy.ChatAdapter(use_json_adapter_fallback=False)):
        return sampling.ask(program, inputs, k=k, store=store, model_version=model_version, checkout=checkout)


def _lines(answers):
    return [[finding["line"] for finding in answer.findings] for answer in answers]


THREE = [_answer(("app.py", 6, "path")), _answer(("app.py", 9, "path")), _answer()]


# ---- distinct samples ------------------------------------------------------------------------------------------


def test_three_samples_are_three_requests_to_the_model_and_three_kept_answers(tmp_path):
    store, engine, program = FileStore(tmp_path / "store"), ScriptedEngine(THREE), hp.HuntProgram()
    answers = _ask(engine, program, _inputs(program), store)
    assert len(engine.requests) == 3  # DSPy's cache did not answer samples 1 and 2 with sample 0's answer
    assert _lines(answers) == [[6], [9], []]
    assert [answer.sample for answer in answers] == [0, 1, 2]
    assert [answer.rollout_id for answer in answers] == [sampling.rollout_id_for(answer.answer_key) for answer in answers]
    assert len({answer.rollout_id for answer in answers}) == 3
    assert [answer.source for answer in answers] == ["model"] * 3
    assert len({answer.answer_key for answer in answers}) == 3
    assert len({answer.request_digest for answer in answers}) == 1  # one question, three samples of its answer
    assert all(answer.failed is False and answer.dspy_cache_hits == 0 and answer.calls == 1 for answer in answers)
    assert all(answer.usd > 0 for answer in answers)
    assert len(store.blob_names(ANSWER_CACHE_PREFIX)) == 3


def test_without_the_sample_index_dspy_returns_one_answer_three_times(tmp_path):
    """The control: the same three calls with no rollout id reach the engine once. This is what `ask` prevents."""
    engine, program = ScriptedEngine(THREE), hp.HuntProgram()
    lm = _lm(engine)
    with dspy.context(lm=lm, adapter=dspy.ChatAdapter(use_json_adapter_fallback=False)):
        lines = [[finding["line"] for finding in program(**_inputs(program)).findings] for _ in range(3)]
    assert len(engine.requests) == 1 and lines == [[6], [6], [6]]
    assert [bool(entry["usage"]) for entry in lm.history] == [True, False, False]  # a DSPy cache hit has no usage


def test_the_sample_index_does_not_change_the_question_sent(tmp_path):
    engine, program = ScriptedEngine(THREE), hp.HuntProgram()
    _ask(engine, program, _inputs(program), FileStore(tmp_path / "store"))
    sent = [repr(request) for request in engine.requests]
    assert sent[0] == sent[1] == sent[2] and "rollout" not in sent[0]


def test_the_runner_meter_sees_the_sampled_calls(tmp_path):
    engine, program = ScriptedEngine(THREE), hp.HuntProgram()
    lm = _lm(engine)
    with dspy.context(lm=lm, adapter=dspy.ChatAdapter(use_json_adapter_fallback=False)):
        answers = sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))
    assert len(lm.history) == 3
    assert runner.spent_since(lm.history, 0) == pytest.approx(sum(answer.usd for answer in answers))


# ---- the answer store ------------------------------------------------------------------------------------------


def test_a_second_ask_is_served_from_the_store_without_a_model_call(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    first = _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    blobs = _blobs(store)
    assert len(blobs) == 3
    silent = ScriptedEngine([])
    second = _ask(silent, program, _inputs(program), store)
    assert silent.requests == []
    assert [answer.source for answer in second] == ["store"] * 3
    assert [answer.usd for answer in second] == [0.0] * 3
    assert [answer.calls for answer in second] == [0] * 3
    assert [answer.answer_key for answer in second] == [answer.answer_key for answer in first]
    assert [answer.findings for answer in second] == [answer.findings for answer in first]
    assert [answer.raw for answer in second] == [answer.raw for answer in first]
    assert _blobs(store) == blobs


def _blobs(store):
    """The stored answers by name; keyed blobs are read without the content-address check, which would drop them."""
    return {name: store.get_blob(ANSWER_CACHE_PREFIX, name, verify=False) for name in store.blob_names(ANSWER_CACHE_PREFIX)}


def test_a_changed_annotation_byte_is_a_miss(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    edited = [{**ROWS[0], "feature.joern.flows": ["source request.args at app.py:5 -> sink open at app.py:7"]}]
    engine = ScriptedEngine(THREE)
    answers = _ask(engine, program, _inputs(program, edited), store)
    assert len(engine.requests) == 3 and [answer.source for answer in answers] == ["model"] * 3


def test_a_changed_model_version_is_a_miss(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    engine = ScriptedEngine(THREE)
    answers = _ask(engine, program, _inputs(program), store, model_version="deepseek-flash@2027-01")
    # Same model id, new version label: DSPy's cache, which knows only the id, must not answer for the new version.
    assert len(engine.requests) == 3 and [answer.source for answer in answers] == ["model"] * 3
    assert [answer.dspy_cache_hits for answer in answers] == [0, 0, 0]
    assert answers[0].model_version == "deepseek-flash@2027-01"


def test_the_model_version_defaults_to_the_configured_model(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    engine = ScriptedEngine(THREE)
    answers = _ask(engine, program, _inputs(program), store, model="openai/deepseek-v4-pro")
    assert len(engine.requests) == 3 and answers[0].model_version == "openai/deepseek-v4-pro"


def test_a_new_sample_index_is_a_miss_and_the_old_ones_hit(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    engine = ScriptedEngine([_answer(("app.py", 30, "path"))])
    answers = _ask(engine, program, _inputs(program), store, k=4)
    assert len(engine.requests) == 1
    assert [answer.source for answer in answers] == ["store", "store", "store", "model"]
    assert _lines(answers) == [[6], [9], [], [30]]


def test_two_arms_that_render_the_same_bytes_share_answers(tmp_path):
    """Masking the producer or its column hides the same input: the request bytes are equal, so is the key."""
    store = FileStore(tmp_path / "store")
    by_producer, by_column = hp.HuntProgram(mask=["joern"]), hp.HuntProgram(mask=["feature.joern.flows"])
    assert _inputs(by_producer) == _inputs(by_column)
    _ask(ScriptedEngine(THREE), by_producer, _inputs(by_producer), store)
    silent = ScriptedEngine([])
    answers = _ask(silent, by_column, _inputs(by_column), store)
    assert silent.requests == [] and [answer.source for answer in answers] == ["store"] * 3


def test_a_compiled_program_is_not_served_an_uncompiled_answer(tmp_path):
    store, plain = FileStore(tmp_path / "store"), hp.HuntProgram()
    _ask(ScriptedEngine(THREE), plain, _inputs(plain), store)
    compiled = hp.HuntProgram()
    compiled.hunt.demos = [dspy.Example(change_summary="x.py::f", findings="[]").with_inputs("change_summary")]
    assert _inputs(compiled) == _inputs(plain)
    engine = ScriptedEngine(THREE)
    answers = _ask(engine, compiled, _inputs(compiled), store)
    assert len(engine.requests) == 3 and [answer.source for answer in answers] == ["model"] * 3
    assert answers[0].request_digest != sampling.request_digest(plain, _inputs(plain), lm=_lm(ScriptedEngine([])))


def test_changed_instructions_are_another_request():
    plain, edited = hp.HuntProgram(), hp.HuntProgram()
    edited.hunt.signature = edited.hunt.signature.with_instructions("Report every file operation.")
    lm = _lm(ScriptedEngine([]))
    assert sampling.request_digest(plain, _inputs(plain), lm=lm) != sampling.request_digest(edited, _inputs(edited), lm=lm)


def test_generation_settings_are_part_of_the_request_and_the_key_is_not():
    program = hp.HuntProgram()
    engine = ScriptedEngine([])
    base = dspy.LM(MODEL, engine=engine, cache=True, temperature=0.0, max_tokens=512)
    warmer = dspy.LM(MODEL, engine=engine, cache=True, temperature=0.7, max_tokens=512)
    assert sampling.request_digest(program, _inputs(program), lm=base) != sampling.request_digest(program, _inputs(program), lm=warmer)
    assert sampling.request_digest(program, _inputs(program), lm=base) == sampling.request_digest(
        program, _inputs(program), lm=base.copy(rollout_id=7)
    )


def test_a_program_with_tools_needs_the_checkout_in_its_key(tmp_path):
    program = hp.HuntProgram(tools=hp.repository_tools(tmp_path))
    with dspy.context(lm=_lm(ScriptedEngine([]))), pytest.raises(ValueError, match="checkout"):
        sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))
    lm = _lm(ScriptedEngine([]))
    one = sampling.request_digest(program, _inputs(program), lm=lm, checkout="repo@" + "a" * 40)
    other = sampling.request_digest(program, _inputs(program), lm=lm, checkout="repo@" + "b" * 40)
    assert one != other


def test_ask_refuses_a_predictor_with_its_own_model(tmp_path):
    """Predict takes its own LM before the configured one: the sample's LM, and so its sample index, would be bypassed."""
    program = hp.HuntProgram()
    program.hunt.lm = _lm(ScriptedEngine([]))
    with dspy.context(lm=_lm(ScriptedEngine([]))), pytest.raises(ValueError, match="its own model"):
        sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))


def test_ask_refuses_without_a_configured_model(tmp_path):
    program = hp.HuntProgram()
    with dspy.context(lm=None), pytest.raises(ValueError, match="no model"):
        sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))


@pytest.mark.parametrize("value", [7, None])
def test_ask_refuses_a_predictor_config_that_sets_the_rollout_id(tmp_path, value):
    """A predictor's `config` is merged over the sample's LM settings: its rollout id would replace the sample index,
    and three samples would be one DSPy cache entry stored three times. `None` removes the index the same way."""
    program = hp.HuntProgram()
    program.hunt.config = {"rollout_id": value}
    engine = ScriptedEngine(THREE)
    with pytest.raises(ValueError, match="rollout_id"):
        _ask(engine, program, _inputs(program), FileStore(tmp_path / "store"))
    assert engine.requests == []


# Settings whose effect the stored answer's key does not hold. Headers leave the digest with the credentials
# (`sampling_request._CREDENTIALS`), so a header that changes the answer would be served under the key of a request
# without it; more than one completion per call is several answers under one sample index.
HEADERS = {"headers": {"X-Route": "fast"}, "extra_headers": {"X-Route": "fast"}}
COMPLETIONS = {"n": 2, "num_generations": 2}


@pytest.mark.parametrize("name", sorted(HEADERS))
def test_ask_refuses_headers_on_the_model(tmp_path, name):
    """A custom engine refuses headers itself (they are client settings), so the model here has none: were it asked,
    the blocked network would fail the test as well."""
    lm = dspy.LM(MODEL, cache=False, num_retries=0, temperature=0.0, max_tokens=64, **{name: HEADERS[name]})
    program = hp.HuntProgram()
    with dspy.context(lm=lm, adapter=dspy.ChatAdapter(use_json_adapter_fallback=False)), pytest.raises(ValueError, match=f"ask: .*{name}"):
        sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))


@pytest.mark.parametrize("name", sorted(COMPLETIONS))
def test_ask_refuses_more_than_one_completion_per_call_on_the_model(tmp_path, name):
    program, engine = hp.HuntProgram(), ScriptedEngine(THREE * 2)
    with pytest.raises(ValueError, match=f"ask: .*{name}"):
        _ask(engine, program, _inputs(program), FileStore(tmp_path / "store"), **{name: COMPLETIONS[name]})
    assert engine.requests == []


@pytest.mark.parametrize("name", sorted(COMPLETIONS))
def test_ask_refuses_more_than_one_completion_per_call_in_a_predictor_config(tmp_path, name):
    """A predictor's `config` is merged over the model's settings for its calls (`predict/predict.py` line 157)."""
    program, engine = hp.HuntProgram(), ScriptedEngine(THREE * 2)
    program.hunt.config = {name: COMPLETIONS[name]}
    with pytest.raises(ValueError, match=f"ask: .*{name}"):
        _ask(engine, program, _inputs(program), FileStore(tmp_path / "store"))
    assert engine.requests == []


@pytest.mark.parametrize("name", sorted(HEADERS))
def test_ask_refuses_headers_in_a_predictor_config(tmp_path, name):
    """With a custom engine DSPy itself refuses a header at the call, so this model has none (as above): the refusal
    must be `ask`'s, before the request is prepared."""
    lm = dspy.LM(MODEL, cache=False, num_retries=0, temperature=0.0, max_tokens=64)
    program = hp.HuntProgram()
    program.hunt.config = {name: HEADERS[name]}
    with dspy.context(lm=lm, adapter=NO_FALLBACK), pytest.raises(ValueError, match=f"ask: .*{name}"):
        sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))


def test_ask_accepts_one_completion_per_call(tmp_path):
    program, engine = hp.HuntProgram(), ScriptedEngine(THREE)
    answers = _ask(engine, program, _inputs(program), FileStore(tmp_path / "store"), n=1)
    assert len(engine.requests) == 3 and _lines(answers) == [[6], [9], []]


# ---- a program with tools: every sample starts with a fresh record of what its tools read --------------------------

READ = (
    "[[ ## next_thought ## ]]\nread the file\n\n[[ ## next_tool_name ## ]]\nread_file\n\n"
    '[[ ## next_tool_args ## ]]\n{"path": "app.py"}\n\n[[ ## completed ## ]]'
)
FINISH = "[[ ## next_thought ## ]]\ndone\n\n[[ ## next_tool_name ## ]]\nfinish\n\n[[ ## next_tool_args ## ]]\n{}\n\n[[ ## completed ## ]]"


def _cites(line):
    finding = {"path": "app.py", "line": line, "family": "path", "cited_lines": [line]}
    return f"[[ ## reasoning ## ]]\nr\n\n[[ ## findings ## ]]\n{json.dumps([finding])}\n\n[[ ## completed ## ]]"


READS_40 = [READ, FINISH, _cites(40)]  # a sample whose tool reads app.py, then cites line 40
CITES_40 = [FINISH, _cites(40)]  # a sample that reads nothing and cites line 40, which the inputs do not show
CHECKOUT = "repo@" + "a" * 40


def _repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("\n".join(TEXT["app.py"] + [f"x{number} = {number}" for number in range(60)]) + "\n")
    return root


def _tool_program(root, **options):
    program = hp.HuntProgram(tools=hp.repository_tools(root), **options)
    program.bind(root)
    return program


def _families(answer):
    return [(finding["family"], finding.get("unknown_reason")) for finding in answer.findings]


def _ask_tools(monkeypatch, root, *scripts, store=None):
    """Ask a fresh tool program once per script, in order, over a fresh DSPy cache."""
    monkeypatch.setattr(dspy, "cache", Cache(False, True, None))
    program = _tool_program(root)
    engine = ScriptedEngine([line for script in scripts for line in script])
    answers = _ask(engine, program, _inputs(program), store, k=len(scripts), checkout=CHECKOUT)
    assert engine.script == []
    return answers


def test_a_sample_does_not_see_what_an_earlier_samples_tools_read(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    answers = _ask_tools(monkeypatch, root, READS_40, CITES_40, CITES_40)
    not_shown = [("unknown", "cited_line_not_shown")]
    assert [_families(answer) for answer in answers] == [[("path", None)], not_shown, not_shown]
    alone = _ask_tools(monkeypatch, root, CITES_40)
    assert answers[1].findings == answers[2].findings == alone[0].findings


def test_a_tool_samples_answer_is_the_same_alone_first_or_last(tmp_path, monkeypatch):
    """A stored answer must be a function of its key, so it cannot depend on which samples ran before it."""
    root = _repo(tmp_path)
    alone, first, last = (
        _ask_tools(monkeypatch, root, CITES_40),
        _ask_tools(monkeypatch, root, CITES_40, READS_40),
        _ask_tools(monkeypatch, root, READS_40, CITES_40),
    )
    assert alone[0].findings == first[0].findings == last[1].findings
    assert _families(alone[0]) == [("unknown", "cited_line_not_shown")]
    assert first[1].findings == last[0].findings == _ask_tools(monkeypatch, root, READS_40)[0].findings
    assert _families(last[0]) == [("path", None)]


def test_a_store_hit_of_a_tool_sample_neither_needs_nor_changes_what_tools_read(tmp_path, monkeypatch):
    """A stored answer keeps the findings as checked when it was asked, against what that sample's own tools read."""
    root, store = _repo(tmp_path), FileStore(tmp_path / "store")
    program = _tool_program(root)
    first = _ask(ScriptedEngine(READS_40 + CITES_40), program, _inputs(program), store, k=2, checkout=CHECKOUT)
    record = program.seen
    record.clear()
    record["other.py"] = {1}
    silent = ScriptedEngine([])
    second = _ask(silent, program, _inputs(program), store, k=2, checkout=CHECKOUT)
    assert silent.requests == [] and [answer.source for answer in second] == ["store", "store"]
    assert [answer.findings for answer in second] == [answer.findings for answer in first]
    assert [_families(answer) for answer in second] == [[("path", None)], [("unknown", "cited_line_not_shown")]]
    assert program.seen is record and record == {"other.py": {1}}


# ---- what the request digest covers: what DSPy prepares to send ---------------------------------------------------


class Wider(pydantic.BaseModel):
    """The answer's schema with one more required field: the system message carries the schema, `dump_state` not."""

    path: str
    line: int
    family: str
    function: str


def _widened(program):
    program.hunt.signature = program.hunt.signature.with_updated_fields("findings", type_=list[Wider])
    return program


def _change_schema(program, monkeypatch):
    _widened(program)
    return {}


def _change_predictor_temperature(program, monkeypatch):
    program.hunt.config = {"temperature": 1.0}
    return {}


def _change_dspy_version(program, monkeypatch):
    monkeypatch.setattr(dspy, "__version__", "3.4.99")
    return {}


CHANGED_PARTS = {
    "schema": _change_schema,
    "predictor_temperature": _change_predictor_temperature,
    "stop": lambda program, monkeypatch: {"stop": ["\n\n\n"]},
    "extra_body": lambda program, monkeypatch: {"extra_body": {"thinking": {"type": "enabled"}}},
    "model_type": lambda program, monkeypatch: {"model_type": "responses"},
    "dspy_version": _change_dspy_version,
}


@pytest.mark.parametrize("change", CHANGED_PARTS.values(), ids=CHANGED_PARTS.keys())
def test_a_changed_request_part_is_a_miss(tmp_path, monkeypatch, change):
    """Each pair was served from the store before: the digest listed parts and missed these."""
    store, plain = FileStore(tmp_path / "store"), hp.HuntProgram()
    first = _ask(ScriptedEngine(THREE), plain, _inputs(plain), store)
    changed = hp.HuntProgram()
    settings = change(changed, monkeypatch)
    second = _ask(ScriptedEngine(THREE), changed, _inputs(changed), store, **settings)
    assert [answer.source for answer in second] == ["model"] * 3
    assert second[0].request_digest != first[0].request_digest


def _sent_and_digest(program=None, *, adapter=None, inputs=None, **settings):
    """The request the engine received for the program's first call, and the digest `ask` would key it by."""
    program = program or hp.HuntProgram()
    inputs = _inputs(program) if inputs is None else inputs
    engine = ScriptedEngine([_answer()])
    with dspy.context(lm=_lm(engine, cache=False, **settings), adapter=adapter or dspy.ChatAdapter(use_json_adapter_fallback=False)):
        digest = sampling.request_digest(program, inputs)
        program(**inputs)
    return request_to_dict(engine.requests[0]), digest


def _demo(program):
    program.hunt.demos = [dspy.Example(change_summary="x.py::f", findings="[]").with_inputs("change_summary")]
    return program


def _described(program):
    program.hunt.signature = program.hunt.signature.with_updated_fields("hunks", desc="Changed line ranges.")
    return program


def _instructed(program):
    program.hunt.signature = program.hunt.signature.with_instructions("Report every file operation.")
    return program


def _configured(program):
    program.hunt.config = {"temperature": 1.0}
    return program


def _one_byte_more():
    inputs = _inputs(hp.HuntProgram())
    return {**inputs, "hunks": inputs["hunks"] + " "}


# name -> (keyword arguments of `_sent_and_digest`, whether the request sent changes)
VARIATIONS = {
    "schema": (lambda: {"program": _widened(hp.HuntProgram())}, True),
    "field_description": (lambda: {"program": _described(hp.HuntProgram())}, True),
    "demo": (lambda: {"program": _demo(hp.HuntProgram())}, True),
    "instruction": (lambda: {"program": _instructed(hp.HuntProgram())}, True),
    "predictor_config_temperature": (lambda: {"program": _configured(hp.HuntProgram())}, True),
    "lm_stop_list": (lambda: {"stop": ["\n\n\n"]}, True),
    "max_tokens": (lambda: {"max_tokens": 256}, True),
    "adapter_kind": (lambda: {"adapter": dspy.JSONAdapter()}, True),
    "input_byte": (lambda: {"inputs": _one_byte_more()}, True),
    "mask_hides_an_input": (lambda: {"program": hp.HuntProgram(mask=["joern"])}, True),
    "mask_hides_nothing_shown": (lambda: {"program": hp.HuntProgram(mask=["no.such.column"])}, False),
    "rollout_id": (lambda: {"rollout_id": 7}, False),
}


@pytest.mark.parametrize("name", VARIATIONS)
def test_the_digest_changes_exactly_when_the_request_sent_changes(name):
    make, changes = VARIATIONS[name]
    base_sent, base_digest = _sent_and_digest()
    sent, digest = _sent_and_digest(**make())
    assert (sent != base_sent) is changes
    assert (digest != base_digest) is changes


# Settings a canonical engine receives (`_INGEST_CONFIG_KEYS` and `_INGEST_EXTENSIONS_KEYS` of lm15's chat ingest).
ON_THE_WIRE = [
    {},
    {"stop": ["\n\n\n"]},
    {"seed": 3},
    {"top_p": 0.5},
    {"presence_penalty": 0.5},
    {"frequency_penalty": 0.5},
    {"logit_bias": {"50256": -100}},
    {"user": "e1"},
    {"metadata": {"run": "e1"}},
    {"response_format": {"type": "json_object"}},
    {"max_tokens": 64, "temperature": 0.9, "seed": 1, "stop": ["\n"]},
]


@pytest.mark.parametrize("adapter", ["chat", "json"])
@pytest.mark.parametrize("settings", ON_THE_WIRE, ids=lambda settings: ",".join(settings) or "none")
def test_the_request_sent_is_rebuilt_from_the_digest_input(settings, adapter):
    """The guard: DSPy's own conversion of the digest input gives the request the engine received, whole. A setting
    that reached the engine and is missing from the digest input fails here, whatever its name."""
    program = _configured(hp.HuntProgram())
    engine = ScriptedEngine([_answer()])
    chosen = dspy.ChatAdapter(use_json_adapter_fallback=False) if adapter == "chat" else dspy.JSONAdapter()
    with dspy.context(lm=_lm(engine, cache=False, **settings), adapter=chosen):
        asked = sampling_request.first_request(program, _inputs(program))
        program(**_inputs(program))
    body = {name: value for name, value in asked.items() if name != "_fn_identifier"}
    rebuilt = _canonical(PreparedCall(None, None, {}, body, None, False, 1, True))
    assert request_to_dict(rebuilt) == request_to_dict(engine.requests[0])


def test_the_static_parts_of_later_calls_are_in_the_digest(tmp_path):
    """A tool loop's first call is its `react` step; the answer comes from `extract`, whose prompt it does not show."""
    root = _repo(tmp_path)
    program, other, fewer = _tool_program(root), _tool_program(root), _tool_program(root, max_iters=2)
    other.hunt.extract.predict.signature = other.hunt.extract.predict.signature.with_instructions("Say nothing.")
    lm = _lm(ScriptedEngine([]))
    first = [sampling_request.first_request(p, _inputs(p), lm=lm) for p in (program, other, fewer)]
    digests = [sampling.request_digest(p, _inputs(p), lm=lm, checkout=CHECKOUT) for p in (program, other, fewer)]
    assert first[0] == first[1] == first[2]
    assert len(set(digests)) == 3


def test_the_digest_refuses_a_predictor_with_its_own_model():
    """Its own model would be called to prepare the request; the digest never calls a model."""
    program, own = hp.HuntProgram(), ScriptedEngine([_answer()])
    program.hunt.lm = _lm(own)
    with pytest.raises(ValueError, match="its own model"):
        sampling.request_digest(program, _inputs(program), lm=_lm(ScriptedEngine([])))
    assert own.requests == []


def test_the_stopping_copy_stops_sync_and_async_calls_before_the_engine():
    engine = ScriptedEngine([_answer(), _answer()])
    stopping = sampling_request._stopping_copy(_lm(engine))
    messages = [{"role": "user", "content": "x"}]
    with pytest.raises(sampling_request._Asked):
        stopping(messages=messages)
    with pytest.raises(sampling_request._Asked):
        asyncio.run(stopping.acall(messages=messages))
    assert engine.requests == []


def test_no_credential_enters_a_digest_input():
    """The key and the auth header stay out of the digest input; where the question goes stays in. No call is made."""
    lm = dspy.LM(
        MODEL,
        api_base="http://127.0.0.1:9/v1",
        api_key="placeholder-not-a-key",
        extra_headers={"Authorization": "Bearer placeholder-header"},
        cache=False,
        num_retries=0,
        max_tokens=64,
    )
    program = hp.HuntProgram()
    text = json.dumps(sampling_request.request_parts(program, _inputs(program), lm=lm), default=str)
    assert "placeholder-not-a-key" not in text and "placeholder-header" not in text
    assert "http://127.0.0.1:9/v1" in text


# ---- parts of the key that no request shows: the adapter, the program, the code that decides what is stored ---------

NO_FALLBACK = dspy.ChatAdapter(use_json_adapter_fallback=False)


def _parts(program, adapter=NO_FALLBACK):
    return sampling_request.request_parts(program, _inputs(program), lm=_lm(ScriptedEngine([])), adapter=adapter)


def _differing(one, other):
    return {name for name in one if one[name] != other[name]}


def test_the_adapter_is_in_the_key_where_no_request_shows_it(tmp_path):
    """The JSON fallback is a second request that the first does not show: switching it on changes no byte of the
    first request and none of a predictor's static request, so only the `adapter` part keeps the two keys apart."""
    program, store = hp.HuntProgram(), FileStore(tmp_path / "store")
    assert _differing(_parts(program), _parts(program, dspy.ChatAdapter())) == {"adapter"}
    _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    engine = ScriptedEngine(THREE)
    with dspy.context(lm=_lm(engine), adapter=dspy.ChatAdapter()):
        answers = sampling.ask(program, _inputs(program), store=store)
    assert len(engine.requests) == 3 and [answer.source for answer in answers] == ["model"] * 3


class Confident(hp.HuntProgram):
    """The requests of `HuntProgram`, another answer: findings below a confidence of 0.9 are dropped."""

    def forward(self, **inputs):
        prediction = super().forward(**inputs)
        findings = [finding for finding in prediction.findings if finding.get("confidence", 0.0) >= 0.9]
        return dspy.Prediction(**{**prediction.toDict(), "findings": findings})


def test_the_program_is_in_the_key_where_no_request_shows_it(tmp_path):
    plain, confident, store = hp.HuntProgram(), Confident(), FileStore(tmp_path / "store")
    assert _differing(_parts(plain), _parts(confident)) == {"program"}
    _ask(ScriptedEngine(THREE), plain, _inputs(plain), store)
    engine = ScriptedEngine(THREE)
    answers = _ask(engine, confident, _inputs(confident), store)
    assert len(engine.requests) == 3 and [answer.source for answer in answers] == ["model"] * 3
    assert _lines(answers) == [[], [], []]  # the scripted findings carry the default confidence of 0.5


# The modules whose code decides what a stored answer holds, by the maintainer's word of 2026-12-07 (task 3.4) and of
# Amendment 17, listed here on their own: the key must hold each. `hunter_tools` is the package-level module `program.py`
# imports; the answer store's module (`annotations/cache.py`: `put_answer`, `get_answer`, `answer_key`), the family list
# (`model/taxonomy.py`, `FAMILY_IDS` in `program.py`), and the source readers behind the tools (`hunter_tools` imports
# `preprocess.enumerate_source_files` and `source.callers_of`, `source.product_files`).
DECIDES_WHAT_IS_STORED = (
    "openultrasast.hunt.program",
    "openultrasast.hunter_tools",
    "openultrasast.hunt.sampling",
    "openultrasast.hunt.sampling_request",
    "openultrasast.hunt.annotations.cache",
    "openultrasast.model.taxonomy",
    "openultrasast.preprocess",
    "openultrasast.source",
)


def test_the_listed_modules_are_the_ones_the_answer_path_imports():
    """The list above is checked against the code, so a reader the tools stop or start using is seen here."""
    import openultrasast.hunter_tools as tools
    from openultrasast.hunt.annotations import cache

    assert tools.enumerate_source_files.__module__ == "openultrasast.preprocess"
    assert {tools.callers_of.__module__, tools.product_files.__module__} == {"openultrasast.source"}
    assert {sampling.put_answer.__module__, sampling.get_answer.__module__, sampling.answer_key.__module__} == {cache.__name__}
    assert hp.FAMILY_IDS is importlib.import_module("openultrasast.model.taxonomy").FAMILY_IDS


def test_the_module_bytes_are_read_once_at_import_and_not_at_each_ask(monkeypatch):
    """A live-mounted source edited during a run would otherwise key the old code's answers under the new digest
    (tasks.md, 3.4 note): the digests come from the bytes read when the key's module was imported."""
    loaded = sampling_request.module_digests()

    def refused(self, *args, **kwargs):
        raise AssertionError(f"a module file was read again: {self}")

    with monkeypatch.context() as patched:
        for target, name in ((Path, "read_bytes"), (Path, "open"), (__import__("builtins"), "open")):
            patched.setattr(target, name, refused)
        again = sampling_request.module_digests()
    assert again == loaded


def test_the_key_holds_the_digest_of_each_module_that_decides_what_is_stored():
    expected = {}
    for name in DECIDES_WHAT_IS_STORED:
        data = Path(str(importlib.import_module(name).__file__)).read_bytes()
        assert len(data) > 1000, name  # the instrument: the module's file was read, not an empty stand-in
        expected[name] = hashlib.sha256(data).hexdigest()
    assert _parts(hp.HuntProgram())["modules"] == expected


@pytest.mark.parametrize("name", DECIDES_WHAT_IS_STORED)
def test_an_edited_module_that_decides_what_is_stored_is_a_miss(tmp_path, monkeypatch, name):
    """One more line in one module, read through the key's own reader: no file is edited."""
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    first = _ask(ScriptedEngine(THREE), program, _inputs(program), store)
    unedited = sampling_request._module_bytes

    def edited(module):
        return unedited(module) + (b"\n# edited: the same module with one more line\n" if module == name else b"")

    monkeypatch.setattr(sampling_request, "_module_bytes", edited)
    engine = ScriptedEngine(THREE)
    second = _ask(engine, program, _inputs(program), store)
    assert len(engine.requests) == 3 and [answer.source for answer in second] == ["model"] * 3
    assert second[0].request_digest != first[0].request_digest


def test_with_the_default_adapter_the_json_fallback_is_asked_under_the_samples_index(tmp_path):
    """DSPy's default adapter (`settings.adapter` unset) is a ChatAdapter with the JSON fallback on, as is the adapter
    `ousast-hunt` configures (`cli.py`, `dspy.ChatAdapter()`): an answer the chat format cannot parse is asked again as
    JSON. The fallback carries the sample's rollout id, so a later run on the same DSPy cache reads both calls of that
    sample from it; and the key is not the key with the fallback off. The adapter is unset here explicitly: other
    tests configure one for the whole process."""
    program = hp.HuntProgram()
    fallback = json.dumps({"findings": [{"path": "app.py", "line": 7, "family": "path"}]})
    engine = ScriptedEngine([_answer(A6), "not the chat format", fallback, _answer()])
    with dspy.context(lm=_lm(engine), adapter=None):
        assert dspy.settings.adapter is None
        answers = sampling.ask(program, _inputs(program), store=FileStore(tmp_path / "store"))
    assert len(engine.requests) == 4
    assert _lines(answers) == [[6], [7], []] and [answer.failed for answer in answers] == [False] * 3
    assert [answer.calls for answer in answers] == [1, 2, 1]
    assert request_to_dict(engine.requests[1]) != request_to_dict(engine.requests[2])  # the fallback is another request
    assert answers[0].request_digest != sampling.request_digest(program, _inputs(program), lm=_lm(ScriptedEngine([])), adapter=NO_FALLBACK)
    silent = ScriptedEngine([])
    with dspy.context(lm=_lm(silent), adapter=None):
        again = sampling.ask(program, _inputs(program))
    assert silent.requests == [] and _lines(again) == _lines(answers)
    assert [answer.dspy_cache_hits for answer in again] == [1, 2, 1]


# ---- failed answers --------------------------------------------------------------------------------------------


def test_a_failed_call_is_kept_as_a_failed_answer_and_never_stored(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    engine = ScriptedEngine([_answer(("app.py", 6, "path")), RuntimeError("provider said sk-secret"), _answer(("app.py", 8, "path"))])
    answers = _ask(engine, program, _inputs(program), store)
    assert len(answers) == 3
    failed = answers[1]
    assert failed.failed is True and failed.findings == [] and failed.source == "model" and failed.stored is False
    assert "sk-secret" not in failed.failure and failed.failure  # the type only: provider messages can carry a key
    assert len(store.blob_names(ANSWER_CACHE_PREFIX)) == 2
    result = sampling.vote(answers)
    assert result.failed == 1 and [(location.line, location.counts) for location in result.locations] == [(6, True), (8, True)]
    # The next ask buys only the failed sample again.
    retry = ScriptedEngine([_answer(("app.py", 7, "path"))])
    again = _ask(retry, program, _inputs(program), store)
    assert len(retry.requests) == 1 and [answer.source for answer in again] == ["store", "model", "store"]


def test_an_unparseable_answer_is_a_failed_answer_and_never_stored(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    engine = ScriptedEngine([_answer(("app.py", 6, "path")), "no fields here at all", _answer(("app.py", 6, "path"))])
    answers = _ask(engine, program, _inputs(program), store)
    assert answers[1].failed is True and answers[1].failure == "unparseable" and answers[1].parse_failed is True
    assert answers[1].stored is False and len(store.blob_names(ANSWER_CACHE_PREFIX)) == 2


def test_an_unparseable_answer_is_read_again_from_dspys_cache_not_bought_again(tmp_path):
    """The text is the model's answer to that sample: DSPy's cache holds it under the sample's rollout id, so the next
    run on the same DSPy cache reads the same failure at no cost. Asking until it parses would hide the failure."""
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    _ask(ScriptedEngine([_answer(A6), "no fields here at all", _answer(A6)]), program, _inputs(program), store)
    silent = ScriptedEngine([])
    again = _ask(silent, program, _inputs(program), store)
    assert silent.requests == [] and [answer.source for answer in again] == ["store", "model", "store"]
    assert again[1].failure == "unparseable" and again[1].dspy_cache_hits == 1 and again[1].usd == 0.0
    assert again[1].stored is False and len(store.blob_names(ANSWER_CACHE_PREFIX)) == 2


def test_an_empty_findings_list_is_an_answer_not_a_failure(tmp_path):
    store, program = FileStore(tmp_path / "store"), hp.HuntProgram()
    answers = _ask(ScriptedEngine([_answer()] * 3), program, _inputs(program), store)
    assert all(answer.failed is False and answer.findings == [] and answer.stored is True for answer in answers)


def test_without_a_store_every_answer_comes_from_the_model(tmp_path):
    program = hp.HuntProgram()
    engine = ScriptedEngine(THREE)
    answers = _ask(engine, program, _inputs(program), None)
    assert len(engine.requests) == 3 and all(answer.stored is False and answer.source == "model" for answer in answers)


# ---- the vote --------------------------------------------------------------------------------------------------


def _said(*locations, failed=False):
    return {"findings": [{"path": path, "line": line, "family": family} for path, line, family in locations], "failed": failed}


def _shares(result):
    return [(location.path, location.line, location.share, location.counts) for location in result.locations]


A6 = ("app.py", 6, "path")


@pytest.mark.parametrize(
    "answers, expected",
    [
        pytest.param([_said(A6), _said(A6), _said(A6)], [("app.py", 6, 1.0, True)], id="three-of-three"),
        pytest.param(
            [_said(A6), _said(("app.py", 16, "path")), _said()],
            [("app.py", 6, 2 / 3, True), ("app.py", 16, 2 / 3, True)],
            id="two-of-three-ten-apart",
        ),
        pytest.param(
            [_said(A6), _said(("app.py", 17, "path")), _said()],
            [("app.py", 6, 1 / 3, False), ("app.py", 17, 1 / 3, False)],
            id="two-of-three-eleven-apart",
        ),
        pytest.param(
            [_said(A6), _said(("lib.py", 6, "path")), _said()],
            [("app.py", 6, 1 / 3, False), ("lib.py", 6, 1 / 3, False)],
            id="same-line-other-file",
        ),
        pytest.param(
            [_said(failed=True), _said(A6), _said(("app.py", 8, "path"))],
            [("app.py", 6, 2 / 3, True), ("app.py", 8, 2 / 3, True)],
            id="one-failed-two-agree",
        ),
        pytest.param([_said(), _said(), _said()], [], id="three-name-nothing"),
        pytest.param(
            [_said(A6, ("app.py", 7, "path")), _said(), _said()],
            [("app.py", 6, 1 / 3, False), ("app.py", 7, 1 / 3, False)],
            id="one-answer-twice-counts-once",
        ),
        pytest.param(
            [_said(("app.py", 10, "path")), _said(("app.py", 19, "path")), _said(("app.py", 28, "path"))],
            [("app.py", 10, 2 / 3, True), ("app.py", 19, 1.0, True), ("app.py", 28, 2 / 3, True)],
            id="chain-without-transitive-merge",
        ),
        pytest.param(
            [_said(("app.py", 10, "path")), _said(("app.py", 21, "path")), _said(("app.py", 32, "path"))],
            [("app.py", 10, 1 / 3, False), ("app.py", 21, 1 / 3, False), ("app.py", 32, 1 / 3, False)],
            id="chain-eleven-apart",
        ),
    ],
)
def test_the_vote(answers, expected):
    assert _shares(sampling.vote(answers)) == pytest.approx(expected)


def test_the_vote_keeps_which_answers_and_which_families_agree():
    result = sampling.vote([_said(("app.py", 6, "path")), _said(("app.py", 9, "injection")), _said(("app.py", 40, "path"))])
    first = result.locations[0]
    assert (first.path, first.line, first.answers, first.families) == ("app.py", 6, (0, 1), (("injection", 1), ("path", 1)))
    assert result.answers == 3 and result.failed == 0 and result.need == 2
    assert [(location.line, location.counts) for location in result.counted] == [(6, True), (9, True)]


def test_a_failed_answer_names_nothing_even_with_findings():
    result = sampling.vote([_said(A6, failed=True), _said(A6), _said()])
    assert _shares(result) == pytest.approx([("app.py", 6, 1 / 3, False)])


def test_a_finding_without_a_path_or_a_line_names_no_location():
    result = sampling.vote([_said(("", 6, "path")), _said(("app.py", 0, "path")), {"findings": [{"path": "app.py", "family": "path"}]}])
    assert result.locations == () and result.unlocated == 3


def test_the_vote_reads_predictions_and_its_order_is_fixed():
    answers = [dspy.Prediction(findings=[{"path": "b.py", "line": 3, "family": "path"}, A6_DICT], failed=False) for _ in range(3)]
    result = sampling.vote(answers)
    assert [(location.path, location.line) for location in result.locations] == [("app.py", 6), ("b.py", 3)]
    assert sampling.vote(list(reversed(answers))) == result


A6_DICT = {"path": "app.py", "line": 6, "family": "path"}


def test_the_vote_refuses_a_negative_tolerance():
    with pytest.raises(ValueError, match="tolerance"):
        sampling.vote([_said(A6)], tolerance=-1)


def test_the_vote_record_is_plain_data():
    result = sampling.vote([_said(A6), _said(A6), _said()])
    assert json.loads(json.dumps(result.as_dict()))["locations"][0] == {
        "path": "app.py",
        "line": 6,
        "answers": [0, 1],
        "share": 2 / 3,
        "counts": True,
        "families": {"path": 2},
    }


# ---- the live probe, with the scripted model ---------------------------------------------------------------------


def test_the_probe_states_its_bound_makes_three_calls_and_says_where_each_answer_came_from():
    engine = ScriptedEngine(["one", "two", "three"])
    lm = _lm(engine)
    lines: list[str] = []
    records = sampling.probe(lm, write=lines.append)
    assert lines[0].startswith("probe: 3 calls to openai/deepseek-flash, at most ") and "USD" in lines[0]
    assert len(engine.requests) == 3
    assert [record["sample"] for record in records] == [0, 1, 2]
    assert len({record["rollout_id"] for record in records}) == 3
    assert len({record["dspy_cache_key"] for record in records}) == 3
    assert len({record["wire_digest"] for record in records}) == 1
    assert [record["source"] for record in records] == ["provider"] * 3
    assert [record["text"] for record in records] == ["one", "two", "three"]
    assert [record["response_id"] for record in records] == ["resp-1", "resp-2", "resp-3"]  # three responses
    assert sum(1 for line in lines if line.startswith("request ")) == 3
    # Run again over the same DSPy cache: three cache hits, no new request, the responses first received.
    again = sampling.probe(lm, write=lines.append)
    assert len(engine.requests) == 3 and [record["source"] for record in again] == ["dspy_cache"] * 3
    assert [record["response_id"] for record in again] == ["resp-1", "resp-2", "resp-3"]


def test_the_probe_does_not_retry_so_three_calls_are_three_requests():
    engine = ScriptedEngine([LMServerError("busy", retry_after=0), "two", "three", "four"])
    with pytest.raises(LMServerError):
        sampling.probe(_lm(engine, num_retries=3), write=lambda line: None)
    assert len(engine.requests) == 1


def test_the_probe_bound_is_inside_the_e1_ceiling():
    assert 0 < sampling.probe_bound_usd("deepseek-v4-pro") < 0.01


def test_the_probe_command_refuses_without_a_key(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))  # the probe's new cache directory is made first
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="DEEPSEEK_API_KEY"):
        sampling.main(["probe"])


def test_the_probe_command_uses_a_fresh_dspy_cache_unless_one_is_named(tmp_path, monkeypatch, capsys):
    """Three calls reach the provider only if no earlier run's cache answers them; DSPy's price map is the packaged one."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.delenv("LITELLM_LOCAL_MODEL_COST_MAP")
    asked: list[dict] = []

    def build_lm(model, *, cache_dir, temperature, max_tokens):
        asked.append({"cache_dir": cache_dir, "price_map": os.environ.get("LITELLM_LOCAL_MODEL_COST_MAP")})
        return _lm(ScriptedEngine(["one", "two", "three"]), max_tokens=max_tokens)

    monkeypatch.setattr(sampling, "build_lm", build_lm)
    assert sampling.main(["probe"]) == 0 and sampling.main(["probe"]) == 0
    assert sampling.main(["probe", "--cache-dir", str(tmp_path / "named")]) == 0
    fresh = [record["cache_dir"] for record in asked[:2]]
    assert fresh[0] != fresh[1] and all(path.parent == tmp_path and path.is_dir() for path in fresh)
    assert asked[2]["cache_dir"] == tmp_path / "named"
    assert [record["price_map"] for record in asked] == ["true"] * 3
    assert str(fresh[0]) in capsys.readouterr().out
