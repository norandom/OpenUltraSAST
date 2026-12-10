"""The digest of the question a program asks the model (design.md Amendment 1), taken from what DSPy prepares to send.

In the pinned DSPy 3.4.1 one function turns (signature, demos, inputs, settings) into the request: `prepare` of
`dspy/clients/execution.py` (line 98). The adapter has formatted the messages from the predictor's signature (its
instructions, field descriptions and output schema), its demos and the inputs (`adapters/base.py` line 228), and
passes the predictor's `config` with what the adapter adds (a JSON adapter's `response_format`, tools) as call
settings; `prepare` merges those over the LM's settings (line 145) and keeps model, messages and settings in one dict,
`PreparedCall.legacy` (line 166). Every engine's request is made from that dict: `_canonical` (line 170) turns it
into the lm15 `Request` that the native and custom engines receive, and the LiteLLM engine sends it as it is. DSPy's
own response cache keys a call by the same dict plus the kind of call (`PreparedCall.key`, line 58; its
`_fn_identifier` names chat, text or responses, the LM's `model_type`).

`first_request` runs the program on the inputs with a copy of the model that, at its first call, keeps DSPy's
prepared call and stops before any engine is chosen: nothing leaves the process and nothing is cached. The digest
takes that key whole except for the sample index (`rollout_id`, which the answer key holds) and the connection
credentials (`_CREDENTIALS`), which never enter a digest input. The exclusion is the only list: a setting DSPy merges
or passes through is in the digest without being named here. `model` and `api_base` stay in: they say where the
question goes. `tests/test_hunt_sampling.py` rebuilds the request the engine received from this input with DSPy's
own `_canonical`, so a setting that reaches the engine and is missing here fails a test whatever its name.

Later calls of a tool loop or of a program with several predictors depend on what the tools return; what is static
in them is in the digest the same way: each predictor's prepared call with every input set to one fixed placeholder
(its system message with instructions, output schema and, for ReAct, the tool descriptions; its demos; its settings
with its own `config`). Beside those: the inputs as passed, the loop bounds, the adapter and its settings (a JSON
fallback is a second request the first does not show), the program's class, the checkout the tools read (named by
the caller: repository and head), and the DSPy version that formats and converts. The mask is not a part: two arms
that render the same bytes ask the same question.

No request shows our own code that turns a model's text into the stored answer: the program's answer check
(`program.check`), its tools, how `ask` reads and keeps an answer, and this digest. So the digest also holds the
digest of each module that decides what is stored (`modules`, `ANSWER_CODE_MODULES`, by the maintainer's word of
2026-12-07, task 3.4, and Amendment 17): `hunt/program.py`, `hunter_tools.py` (the package-level module the tools call),
`hunt/sampling.py`, this module, the answer store's module (`hunt/annotations/cache.py`: `answer_key`, `put_answer`,
`get_answer`), the family list (`model/taxonomy.py`, whose `FAMILY_IDS` the answer check reads) and the source readers
behind the tools (`preprocess.py` and `source.py`, which `hunter_tools` imports). Their bytes are read once, from where
the interpreter loaded them, when this module is imported (`_LOADED`), so a source edited during a run cannot key the
old code's answers under the new code's digest. An edit of any of them voids every stored answer. Reading the stored
answers (`sampling_vote`, the pages) decides nothing that is stored and is not a part.
"""

from __future__ import annotations

import hashlib
import importlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import dspy
import pydantic
from dspy.clients.execution import IGNORED_CACHE_KEYS, PreparedCall, prepare

# Connection credentials: never part of a digest input. They say who asks, not what is asked.
_CREDENTIALS = frozenset({"api_key", "headers", "extra_headers", "azure_ad_token_provider"})
# The sample index: the answer key holds it (`sampling.rollout_id_for`); the question is the same for every sample.
_SAMPLE_INDEX = "rollout_id"
_PLACEHOLDER = "..."
# The modules whose code decides what a stored answer holds (module docstring), by module name.
ANSWER_CODE_MODULES = (
    "openultrasast.hunt.program",
    "openultrasast.hunter_tools",
    "openultrasast.hunt.sampling",
    "openultrasast.hunt.sampling_request",
    "openultrasast.hunt.annotations.cache",
    "openultrasast.model.taxonomy",
    "openultrasast.preprocess",
    "openultrasast.source",
)


def _plain(value: object) -> Any:
    """JSON form of a value DSPy may hold in a prepared call: a pydantic class by its schema, anything else by text."""
    if isinstance(value, type) and issubclass(value, pydantic.BaseModel):
        return {"pydantic": value.__name__, "schema": value.model_json_schema()}
    if isinstance(value, pydantic.BaseModel):
        return value.model_dump(mode="json")
    return str(value)


def digest(value: object) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=_plain)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class _Asked(BaseException):
    """Raised at the first model call with DSPy's prepared call. A BaseException, so that no `except Exception` on
    the way (ReAct ends its loop on a ValueError, a tool's error becomes an observation) takes it for a failure."""

    def __init__(self, call: PreparedCall) -> None:
        super().__init__("first model call")
        self.call = call


def _stop(self: Any, prompt: Any = None, *, messages: Any = None, **kwargs: Any) -> Any:
    raise _Asked(prepare(self, prompt, messages, kwargs))


async def _astop(self: Any, prompt: Any = None, *, messages: Any = None, **kwargs: Any) -> Any:
    raise _Asked(prepare(self, prompt, messages, kwargs, asynchronous=True))


_STOPPING: dict[type, type] = {}


def _stopping(base: type) -> type:
    """The LM class `base` with a `__call__` and an `acall` that prepare and stop, made once per class."""
    if base not in _STOPPING:
        _STOPPING[base] = type(f"Stopping{base.__name__}", (base,), {"__call__": _stop, "acall": _astop})
    return _STOPPING[base]


def _stopping_copy(lm: Any) -> Any:
    """A copy of `lm` whose first call prepares the request as `lm` would, then stops (`BaseLM.__call__` and `acall`
    without `execute`): same model, settings, cache flag and engine choice, a history of its own."""
    copy = lm.copy()
    copy.__class__ = _stopping(type(lm))
    return copy


def sent(call: PreparedCall, lm: Any) -> dict[str, Any]:
    """DSPy's cache key of a prepared call without the sample index and the credentials (module docstring)."""
    key = call.key(lm, False)
    return {name: value for name, value in key.items() if name not in _CREDENTIALS and name != _SAMPLE_INDEX}


def _prepared(module: Any, inputs: Mapping[str, Any], lm: Any, adapter: Any) -> PreparedCall:
    with dspy.context(lm=_stopping_copy(lm), adapter=adapter):
        try:
            module(**inputs)
        except _Asked as asked:
            return asked.call
    raise ValueError(f"{type(module).__name__} made no model call on these inputs: there is no request to key")


def _configured(lm: Any, adapter: Any) -> tuple[Any, Any]:
    lm = lm if lm is not None else dspy.settings.lm
    if lm is None:
        raise ValueError("no model is configured (dspy.settings.lm)")
    return lm, adapter if adapter is not None else dspy.settings.adapter


def _check_models(program: dspy.Module) -> None:
    """A predictor with its own LM calls it instead of the configured one, so it would be called, not stopped."""
    for name, predictor in program.named_predictors():
        if predictor.lm is not None:
            raise ValueError(f"predictor {name} has its own model: its request cannot be prepared without calling it")


def first_request(program: dspy.Module, inputs: Mapping[str, str], *, lm: Any = None, adapter: Any = None) -> dict[str, Any]:
    """What DSPy prepares to send for the program's first model call on `inputs`, without calling the model."""
    lm, adapter = _configured(lm, adapter)
    _check_models(program)
    return sent(_prepared(program, inputs, lm, adapter), lm)


def _static(program: dspy.Module, lm: Any, adapter: Any) -> dict[str, Any]:
    """Each predictor's prepared call with every input set to one placeholder: what its later calls share."""
    requests = {}
    for name, predictor in program.named_predictors():
        placeholders = dict.fromkeys(predictor.signature.input_fields, _PLACEHOLDER)
        requests[name] = sent(_prepared(predictor, placeholders, lm, adapter), lm)
    return requests


def _adapter(adapter: Any) -> dict[str, Any]:
    """The adapter a predictor uses (`settings.adapter or ChatAdapter()`, `predict/predict.py` line 266), with its
    settings; callbacks only watch."""
    adapter = adapter if adapter is not None else dspy.ChatAdapter()
    settings = {name: value for name, value in sorted(vars(adapter).items()) if name != "callbacks"}
    return {"class": f"{type(adapter).__module__}.{type(adapter).__qualname__}", "settings": settings}


def _read_module(name: str) -> bytes:
    """The bytes of a module's file, read from where the interpreter loaded it (its `__file__`)."""
    return Path(str(importlib.import_module(name).__file__)).read_bytes()


def _module_bytes(name: str) -> bytes:
    """The bytes of a module of the answer key as they were when this module was imported (`_LOADED`): a source edited
    during a run (a live mount) would otherwise key the old code's answers under the new code's digest."""
    return _LOADED[name]


def module_digests() -> dict[str, str]:
    """The digest of each module that decides what a stored answer holds, by module name."""
    return {name: hashlib.sha256(_module_bytes(name)).hexdigest() for name in ANSWER_CODE_MODULES}


def loops(program: dspy.Module) -> list[tuple[str, int]]:
    return [(name, module.max_iters) for name, module in program.named_sub_modules() if isinstance(module, dspy.ReAct)]


def request_parts(
    program: dspy.Module, inputs: Mapping[str, str], *, lm: Any = None, adapter: Any = None, checkout: str | None = None
) -> dict[str, Any]:
    """The digest input of `request_digest` (module docstring). It holds no credential and is never stored."""
    lm, adapter = _configured(lm, adapter)
    return {
        "first": first_request(program, inputs, lm=lm, adapter=adapter),
        "predictors": _static(program, lm, adapter),
        "inputs": dict(inputs),
        "loops": loops(program),
        "adapter": _adapter(adapter),
        "program": f"{type(program).__module__}.{type(program).__qualname__}",
        "checkout": checkout,
        "dspy": dspy.__version__,
        "modules": module_digests(),
    }


def request_digest(
    program: dspy.Module, inputs: Mapping[str, str], *, lm: Any = None, adapter: Any = None, checkout: str | None = None
) -> str:
    """The digest of the question the model receives; the answer key adds the sample index and the model version."""
    return digest(request_parts(program, inputs, lm=lm, adapter=adapter, checkout=checkout))


def message_request(lm: Any, messages: list[dict[str, str]]) -> dict[str, Any]:
    """What DSPy prepares to send for `lm(messages=messages)`, as `sent` reads it (the probe's question)."""
    return sent(prepare(lm, None, messages, {}), lm)


def dspy_cache_key(lm: Any, messages: list[dict[str, str]]) -> str:
    """DSPy's own response-cache key of `lm(messages=messages)` (`execution.py` `_cached`, line 376), for the record.

    Kept last: `_LOADED` below imports the answer key's modules, and `hunt/sampling.py`, which imports this module,
    finds every name it takes from here already defined when this module is imported from it."""
    return str(dspy.cache.cache_key(prepare(lm, None, messages, {}).key(lm, False), IGNORED_CACHE_KEYS))


# The answer key's module bytes, read once when this module is imported (tasks.md, the 3.4 note).
_LOADED: dict[str, bytes] = {name: _read_module(name) for name in ANSWER_CODE_MODULES}
