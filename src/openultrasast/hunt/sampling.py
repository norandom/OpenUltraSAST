"""Three answers to one question, and the vote over them (design.md "Sampling", Amendment 1; Requirement 6.3).

`ask` asks a program k times, each with its own sample index, and keeps every answer. The index reaches DSPy as
`rollout_id` on a copy of the configured LM (`sample_lm`), taken from the stored answer's key (`rollout_id_for`), so
DSPy's cache can serve an answer only under the key the store would serve it under. In the pinned DSPy 3.4.1
`rollout_id` is part of DSPy's cache key (`clients/execution.py` `PreparedCall.key`, line 58) and is never sent
(`_canonical` drops it, line 174; `litellm_completion` pops it, `clients/lm.py` line 699): three samples are three
requests with the same bytes and three cache entries; without it the second and third are cache hits of the first
(`tests/test_hunt_sampling.py` shows both). At temperature 0 the provider may still return one text for the three
requests: its sampling, not a cache. A predictor whose `config` names a rollout id, or whose own LM would replace the
sample's, is refused.

The k samples are asked of one program object, and each starts with fresh per-hunt state (`_fresh_hunt`): the
record of the lines its tools read (`HuntProgram.seen`) is cleared in place, because the tools write into that dict
(`HuntProgram.bind`) and `check` accepts a cited line any tool read into it. So a sample's answer is the same alone,
first or last. Nothing else carries over: `HuntProgram.forward` resets `loop_parse_failed`, and DSPy's module
`history` only records calls.

The answer store (`answer_key`, `put_answer`, `get_answer` of `annotations/cache.py`, under `responses/`, used as
they are) keys an answer by the request digest (`sampling_request`: what DSPy prepares to send), the sample index
and the model version. A stored answer is marked `source` "store" with zero cost and no calls. For a program with
tools it holds its findings as checked when it was asked, against the lines the inputs show and those that sample's
own tools read; a hit returns them as stored and neither reads nor changes the program's record of tool reads.

A failed call (an exception: its type only, since provider messages can carry a key) is kept as a failed answer that
names nothing and is never stored; DSPy caches no failed call, so the next run asks for that sample again. An
unparseable answer is kept as failed and not stored either, but it is the model's answer to that sample: DSPy's cache
holds its text under the sample's rollout id, so a later run on the same DSPy cache reads the same failure at no
cost; only a fresh DSPy cache asks again. Asking until an answer parses would hide failures behind successes. This
follows the runner's instrument-failure rule: a failure is recorded with its reason and never read as an answer. An
empty findings list is an answer ("the change is ordinary"), not a failure. An unreadable store entry raises.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dspy
import pydantic

from ..memory import MemoryStore
from ..model.endpoint import _PRICES, DEFAULT_DETECTOR_MODEL
from . import sampling_request as asked_request
from .annotations import answer_key, get_answer, put_answer
from .program import build_lm
from .runner import spent_since
from .sampling_request import request_digest

log = logging.getLogger(__name__)

SAMPLES = 3
TOLERANCE = 10
ANSWER_SOURCES = ("model", "store")


def _plain(value: object) -> Any:
    """JSON data as the store keeps it, so an answer reads the same from the model and from the store."""
    if isinstance(value, list):
        value = [item.model_dump() if isinstance(item, pydantic.BaseModel) else item for item in value]
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def rollout_id_for(key: str) -> int:
    """The rollout id of one stored-answer key: an integer (DSPy's type) taken from the key's digest.

    The key holds the sample index and the model version, so DSPy's cache, which knows the model only by its id,
    cannot serve one version's answer under another version's key, nor one sample's answer as another's."""
    return int(key[:15], 16)


def sample_lm(lm: Any, rollout_id: int) -> Any:
    """A copy of `lm` whose requests carry `rollout_id`: their own DSPy cache entry, the same bytes sent."""
    return lm.copy(rollout_id=rollout_id)


def _check_askable(program: dspy.Module, lm: Any, k: int, checkout: str | None) -> None:
    if lm is None:
        raise ValueError("ask: no model is configured (dspy.settings.lm)")
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("ask: k is a positive number of samples")
    _check_predictors(program)
    if asked_request.loops(program) and not checkout:
        raise ValueError("ask: a program with tools reads a checkout; name it (repository and head) for the key")


def _check_predictors(program: dspy.Module) -> None:
    """Predict takes its own LM before the configured one, and merges its `config` over the LM's settings
    (`predict/predict.py` lines 158 and 161): either would take the place of the sample's index."""
    for name, predictor in program.named_predictors():
        if predictor.lm is not None:
            raise ValueError(f"ask: predictor {name} has its own model, which would bypass the sample index")
        if "rollout_id" in (getattr(predictor, "config", None) or {}):
            raise ValueError(f"ask: predictor {name} sets rollout_id in its config, which would replace the sample index")


def ask(
    program: dspy.Module,
    inputs: Mapping[str, str],
    k: int = SAMPLES,
    *,
    store: MemoryStore | None = None,
    model_version: str | None = None,
    checkout: str | None = None,
) -> list[dspy.Prediction]:
    """Ask `program` k times with sample indices 0..k-1; every answer is kept, failed ones included, in order.

    `model_version` defaults to the configured model's id. Each prediction carries `findings`, `raw`, `failed`,
    `failure`, `source` ("model" or "store"), `usd`, `calls`, `dspy_cache_hits`, `stored` and its key parts."""
    lm = dspy.settings.lm
    _check_askable(program, lm, k, checkout)
    version = model_version or str(lm.model)
    digest = request_digest(program, inputs, lm=lm, checkout=checkout)
    return [_one_sample(program, inputs, lm, store, digest, version, sample) for sample in range(k)]


def _one_sample(
    program: dspy.Module, inputs: Mapping[str, str], lm: Any, store: MemoryStore | None, digest: str, version: str, sample: int
) -> dspy.Prediction:
    name = answer_key(digest, sample, version)
    rollout_id = rollout_id_for(name)
    key = {"sample": sample, "rollout_id": rollout_id, "request_digest": digest, "model_version": version, "answer_key": name}
    stored = get_answer(store, digest, sample, version) if store is not None else None
    if stored is not None:
        return dspy.Prediction(**key, **_from_store(stored))
    answer = _from_model(program, inputs, lm, rollout_id)
    answer["stored"] = _keep(store, digest, sample, version, answer)
    return dspy.Prediction(**key, **answer)


def _from_store(stored: Mapping[str, Any]) -> dict[str, Any]:
    body = {name: stored.get(name) for name in ("findings", "raw", "parse_failed", "loop_parse_failed", "response_model")}
    return {**body, "failed": False, "failure": None, "source": "store", "usd": 0.0, "usd_when_made": stored.get("usd"),
            "calls": 0, "dspy_cache_hits": 0, "stored": True}  # fmt: skip


def _fresh_hunt(program: dspy.Module) -> None:
    """Forget what an earlier sample's tools read (module docstring). Cleared in place: the tools hold this dict."""
    seen = getattr(program, "seen", None)
    if isinstance(seen, dict):
        seen.clear()


def _from_model(program: dspy.Module, inputs: Mapping[str, str], lm: Any, rollout_id: int) -> dict[str, Any]:
    asked = sample_lm(lm, rollout_id)
    _fresh_hunt(program)
    try:
        with dspy.context(lm=asked):
            answer = _answer(program(**inputs))
    except Exception as error:  # noqa: BLE001  (provider messages can carry a key: type only)
        answer = _failed(type(error).__name__)
    entries = list(asked.history)
    lm.history.extend(entries)  # the copy has its own history; the runner's meter reads the configured LM's
    return {**answer, **_usage(entries)}


def _failed(reason: str) -> dict[str, Any]:
    return {"findings": [], "raw": [], "parse_failed": reason == "unparseable", "loop_parse_failed": False,
            "failed": True, "failure": reason}  # fmt: skip


def _answer(prediction: Any) -> dict[str, Any]:
    findings = getattr(prediction, "findings", None)
    if bool(getattr(prediction, "parse_failed", False)):
        return _failed("unparseable")
    if not isinstance(findings, list):
        return _failed("no_findings")
    return {
        "findings": _plain(findings),
        "raw": _plain(list(getattr(prediction, "raw", []) or [])),
        "parse_failed": False,
        "loop_parse_failed": bool(getattr(prediction, "loop_parse_failed", False)),
        "failed": False,
        "failure": None,
    }


def _usage(entries: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the calls cost and where they were answered: a DSPy cache hit has an empty usage (module `probe`)."""
    return {
        "source": "model",
        "usd": spent_since(list(entries), 0),
        "calls": len(entries),
        "dspy_cache_hits": sum(1 for entry in entries if not entry.get("usage")),
        "response_model": entries[-1].get("response_model") if entries else None,
    }


def _keep(store: MemoryStore | None, digest: str, sample: int, version: str, answer: Mapping[str, Any]) -> bool:
    if store is None or answer["failed"]:
        return False
    body = {name: answer[name] for name in ("findings", "raw", "parse_failed", "loop_parse_failed", "response_model", "usd")}
    try:
        put_answer(store, digest, sample, version, body)
    except Exception as error:  # noqa: BLE001  (the answer is bought; a store that refuses it is said, not raised)
        log.warning("answer store: keeping sample %d of %s failed (%s)", sample, digest[:12], type(error).__name__)
        return False
    return True


# --- The vote ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class NamedLocation:
    """One (path, line) some answer named, the answers that name it within the tolerance, and their families."""

    path: str
    line: int
    answers: tuple[int, ...]
    share: float
    counts: bool
    families: tuple[tuple[str, int], ...]

    def as_dict(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line, "answers": list(self.answers), "share": self.share,
                "counts": self.counts, "families": dict(self.families)}  # fmt: skip


@dataclass(frozen=True)
class Vote:
    answers: int
    failed: int
    need: int
    tolerance: int
    unlocated: int
    locations: tuple[NamedLocation, ...]

    @property
    def counted(self) -> tuple[NamedLocation, ...]:
        return tuple(location for location in self.locations if location.counts)

    def as_dict(self) -> dict[str, Any]:
        head = {"answers": self.answers, "failed": self.failed, "need": self.need, "tolerance": self.tolerance}
        return {**head, "unlocated": self.unlocated, "locations": [location.as_dict() for location in self.locations]}


Named = list[set[tuple[str, int, str]]]


def _field(value: object, name: str, default: Any = None) -> Any:
    return value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)


def _is_location(path: object, line: object) -> bool:
    return isinstance(path, str) and bool(path) and isinstance(line, int) and not isinstance(line, bool) and line > 0


def _named(predictions: Sequence[Any]) -> tuple[Named, int, int]:
    """Per answer the set of (path, line, family) it names; a failed answer names nothing. Also failed and unlocated."""
    named: Named = []
    failed = unlocated = 0
    for prediction in predictions:
        places: set[tuple[str, int, str]] = set()
        if _field(prediction, "failed", False):
            failed += 1
        else:
            for finding in _field(prediction, "findings", None) or []:
                path, line = _field(finding, "path"), _field(finding, "line")
                if _is_location(path, line):
                    places.add((path, line, str(_field(finding, "family") or "unknown")))
                else:
                    unlocated += 1
        named.append(places)
    return named, failed, unlocated


def _location(path: str, line: int, named: Named, tolerance: int, need: int) -> NamedLocation:
    families: Counter[str] = Counter()
    answers = []
    for index, places in enumerate(named):
        near = {family for place_path, place_line, family in places if place_path == path and abs(place_line - line) <= tolerance}
        if near:
            answers.append(index)
            families.update(near)
    return NamedLocation(path, line, tuple(answers), len(answers) / len(named), len(answers) >= need, tuple(sorted(families.items())))


def vote(predictions: Sequence[Any], tolerance: int = TOLERANCE) -> Vote:
    """Every location any answer names, with the share of answers that name it within `tolerance` lines.

    A location counts when a strict majority of the answers name it (two of three): same path, lines at most
    `tolerance` apart -- the line rule of `metric.search_outcome` (`start - tolerance <= line <= end + tolerance`)
    with one line on each side. Each named (path, line) is its own location and its support is read directly, never
    through a third location: of 10, 19 and 28, 10 and 28 do not agree, so 10 and 28 count with two answers each and
    19 with three. An answer counts once per location however often it names it. A failed answer names nothing and
    still counts among the answers. A finding without a path or a positive line names no location (`unlocated`).
    Function names are not read: the program's answer names a path and a line. Ordered by path, then line."""
    if tolerance < 0:
        raise ValueError("location tolerance cannot be negative")
    named, failed, unlocated = _named(predictions)
    need = len(named) // 2 + 1
    places = sorted({(path, line) for answer in named for path, line, _ in answer})
    locations = tuple(_location(path, line, named, tolerance, need) for path, line in places)
    return Vote(len(named), failed, need, tolerance, unlocated, locations)


# --- The live probe ---------------------------------------------------------------------------------------------

PROBE_PROMPT = "Reply with one word: the colour of a clear daytime sky."
PROBE_MAX_TOKENS = 16
# A bound on the probe's input tokens: a token holds at least one byte of the prompt, plus the chat template.
_PROBE_INPUT_TOKENS = 256


def probe_bound_usd(model: str, max_tokens: int = PROBE_MAX_TOKENS) -> float:
    """The most the probe's calls can cost at the registered prices (output capped by `max_tokens`)."""
    prices = _PRICES.get(model.split("/")[-1])
    if prices is None:
        raise ValueError(f"no registered price for {model}: the probe cannot state its bound")
    return SAMPLES * (_PROBE_INPUT_TOKENS * prices.input_per_m + max_tokens * prices.output_per_m) / 1_000_000


def _response_id(entry: Mapping[str, Any]) -> Any:
    """The provider's id of the response in a history entry (an lm15 Response, or LiteLLM's OpenAI-shaped one)."""
    response = entry.get("response")
    if isinstance(response, (list, tuple)):
        response = response[0] if response else None
    return response.get("id") if isinstance(response, Mapping) else getattr(response, "id", None)


def _probe_call(lm: Any, sample: int) -> dict[str, Any]:
    """One probe call, its rollout id derived as `ask` derives it (the question here is the fixed prompt)."""
    messages = [{"role": "user", "content": PROBE_PROMPT}]
    request = asked_request.message_request(lm, messages)
    rollout_id = rollout_id_for(answer_key(asked_request.digest(request), sample, lm.model))
    asked = sample_lm(lm, rollout_id)
    output = asked(messages=messages)[0]
    entry = asked.history[-1]
    return {
        "sample": sample,
        "rollout_id": rollout_id,
        "model": lm.model,
        "settings": {name: value for name, value in request.items() if name != "messages"},
        "wire_digest": asked_request.digest(asked_request.message_request(asked, messages)),
        "dspy_cache_key": asked_request.dspy_cache_key(asked, messages),
        "source": "provider" if entry.get("usage") else "dspy_cache",
        "response_id": _response_id(entry),
        "text": output if isinstance(output, str) else output.get("text"),
        "usage": entry.get("usage"),
        "response_model": entry.get("response_model"),
        "usd": spent_since([entry], 0),
    }


def probe(lm: Any, *, write: Callable[[str], object] = print) -> list[dict[str, Any]]:
    """Three calls with one tiny fixed prompt and sample indices 0, 1, 2; prints the bound first, then each request.

    Each call is made once (`num_retries` 0), so three calls are three requests and a failed one stops the probe.
    `source` is "dspy_cache" when DSPy answered from its cache: DSPy's cache hit has an empty usage
    (`clients/execution.py` line 383, `clients/call_result.py` `CallResult.load`), which `finalize` writes into the
    history entry (line 741); a cached response keeps the provider's `response_id` from the call that bought it.
    `wire_digest` is the digest of what DSPy prepared to send (equal for the three); `dspy_cache_key` is DSPy's key."""
    max_tokens = (lm.kwargs or {}).get("max_tokens")
    if not isinstance(max_tokens, int):
        raise ValueError("the probe states its bound before it starts: the model has no max_tokens")
    bound = probe_bound_usd(lm.model, max_tokens)
    write(f"probe: {SAMPLES} calls to {lm.model}, at most {bound:.6f} USD (max_tokens {max_tokens}); E1 ceiling 10 USD")
    once = lm.copy(num_retries=0)
    records = [_probe_call(once, sample) for sample in range(SAMPLES)]
    for record in records:
        write("request " + json.dumps(record, sort_keys=True, default=str))
    texts, spent = len({record["text"] for record in records}), sum(record["usd"] for record in records)
    write(f"probe: {texts} distinct texts; sources {[record['source'] for record in records]}; spent {spent:.6f} USD")
    return records


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m openultrasast.hunt.sampling")
    commands = parser.add_subparsers(dest="command", required=True)
    live = commands.add_parser("probe", help="three live calls with distinct sample indices (needs DEEPSEEK_API_KEY)")
    live.add_argument("--model", default=DEFAULT_DETECTOR_MODEL)
    live.add_argument("--temperature", type=float, default=0.0)
    live.add_argument("--cache-dir", type=Path, default=None, help="DSPy's response cache; default: a new empty directory")
    args = parser.parse_args(argv)
    # DSPy's price map from its package: on first use it otherwise fetches the map from GitHub
    # (`dspy/clients/model_metadata/__init__.py` `_load`), a request the probe does not count.
    os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "true")
    # A new cache unless one is named, so that no earlier run answers the three calls.
    cache_dir = args.cache_dir if args.cache_dir is not None else Path(tempfile.mkdtemp(prefix="ousast-probe-cache-"))
    lm = build_lm(args.model, cache_dir=cache_dir, temperature=args.temperature, max_tokens=PROBE_MAX_TOKENS)
    print(f"probe: DSPy response cache {cache_dir}")
    probe(lm)
    return 0


if __name__ == "__main__":
    sys.exit(main())
