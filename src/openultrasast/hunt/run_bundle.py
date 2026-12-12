from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any, cast

import dspy

from . import pages, sampling
from . import program as hp

SCHEMA_VERSION = 1
_build_lm = hp.build_lm


class BundleError(ValueError):
    pass


@dataclass(frozen=True)
class LoadedExample:
    directory: Path
    arm_record: Mapping[str, Any]
    model: Mapping[str, Any]
    content_id: str
    run: pages.ExampleRun
    inputs: Mapping[str, str]
    source_digests: Mapping[str, str]
    page: bytes


@dataclass(frozen=True)
class PublishedAttempt:
    attempt_id: str
    status: str


def _object(value: object, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise BundleError(f"{name} is not an object")
    return value


def _array(value: object, name: str) -> list[Any]:
    if not isinstance(value, list):
        raise BundleError(f"{name} is not a list")
    return value


def _string(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or "\0" in value:
        raise BundleError(f"{name} is not a nonempty string")
    return value


def _integer(value: object, name: str, minimum: int | None = None) -> int:
    if type(value) is not int or (minimum is not None and value < minimum):
        raise BundleError(f"{name} is not a valid integer")
    return value


def _boolean(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise BundleError(f"{name} is not a boolean")
    return value


def _number(value: object, name: str, minimum: float | None = None) -> float:
    if type(value) not in (int, float) or not math.isfinite(cast(float, value)) or (minimum is not None and cast(float, value) < minimum):
        raise BundleError(f"{name} is not a valid number")
    return float(cast(float, value))


def _sha(value: object, name: str) -> str:
    digest = _string(value, name)
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise BundleError(f"{name} is not a SHA-256 digest")
    return digest


def _read_json(path: Path, name: str) -> tuple[Mapping[str, Any], bytes]:
    try:
        body = path.read_bytes()
        value = json.loads(body)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BundleError(f"{name} is unreadable ({type(error).__name__})") from None
    return _object(value, name), body


def _canonical(value: object) -> bytes:
    try:
        return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()
    except UnicodeEncodeError:
        raise BundleError("bundle contains text that cannot be encoded as UTF-8") from None


def _manifest(directory: Path, example: str, arm: str) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
    manifest, _ = _read_json(directory / "run.json", "run.json")
    version = _integer(manifest.get("schema_version"), "schema version")
    samples = _integer(manifest.get("samples"), "samples")
    if (version, samples) != (SCHEMA_VERSION, sampling.SAMPLES):
        raise BundleError("run.json has an unsupported schema or sample count")
    arms = _object(manifest.get("arms"), "run.json arms")
    pairs: list[tuple[str, str]] = []
    contents: list[str] = []
    selected: list[Mapping[str, Any]] = []
    for raw in _array(manifest.get("entries"), "run.json entries"):
        entry = _object(raw, "run.json entry")
        pair = (_string(entry.get("example_id"), "entry example_id"), _string(entry.get("arm"), "entry arm"))
        pairs.append(pair)
        contents.append(_sha(entry.get("content_id"), "entry content_id"))
        _sha(entry.get("page_digest"), "entry page digest")
        if pair == (example, arm):
            selected.append(entry)
    if len(set(pairs)) != len(pairs) or len(set(contents)) != len(contents):
        raise BundleError("run.json has duplicate example/arm or content entries")
    if len(selected) != 1 or arm not in arms:
        raise BundleError(f"run has no unique entry and program for example {example!r}, arm {arm!r}")
    return manifest, selected[0], _object(arms[arm], "arm record")


def _shape(value: object, schema: object, name: str) -> Any:
    if schema in (str, int, bool):
        if type(value) is not schema or (schema is str and isinstance(value, str) and "\0" in value):
            raise BundleError(f"{name} has the wrong type")
    elif isinstance(schema, dict):
        value = _object(value, name)
        for key, child in schema.items():
            _shape(value.get(key), child, f"{name}.{key}")
    elif isinstance(schema, list):
        value = _array(value, name)
        if len(schema) == 1:
            for item in value:
                _shape(item, schema[0], f"{name} item")
        elif len(value) != len(schema):
            raise BundleError(f"{name} has the wrong length")
        else:
            for item, child in zip(value, schema, strict=True):
                _shape(item, child, f"{name} item")
    return value


def _example_run(value: object) -> pages.ExampleRun:
    item = _object(value, "example run")
    finding = {"path": str, "line": int, "family": str}
    answer = {"sample": int, "findings": [finding], "failed": bool}
    voted = {"path": str, "line": int, "families": [[str, int]], "agreeing": int, "samples": int, "counts": bool}
    change = {"repo": str, "base": str, "head": str, "kind": str, "files": [{"path": str, "head_lines": [[int, int]]}]}
    _shape(item.get("change"), change, "example change")
    if item["change"]["kind"] == "vulnerability":
        vulnerable = {"family": str, "function": str, "path": str, "label_source": str, "language": str, "function_lines": [int, int]}
        _shape(item["change"], vulnerable, "vulnerable change")
    _shape(item.get("record"), {"status": str, "mask": [str], "inputs_present": [str]}, "example record")
    _number(item["record"].get("usd"), "record usd", 0)
    _shape(item.get("answers"), [answer], "answers")
    _shape(item.get("vote"), [voted], "vote")
    rows = _array(item.get("rows"), "rows")
    for row in rows:
        _shape(row, {"path": str, "line": int}, "row")
        if row.get("feature.source.span") is not None:
            _shape(row["feature.source.span"], [int, int], "row source span")
    annotation = {key: _string(value, "annotation value") for key, value in _object(item.get("annotation"), "annotation").items()}
    answers = []
    for answer_item in item["answers"]:
        failure = answer_item.get("failure")
        if failure is not None and not isinstance(failure, str):
            raise BundleError("answer failure is not a string or null")
        answers.append(pages.Answer(answer_item["sample"], tuple(answer_item["findings"]), answer_item["failed"], failure))
    votes = []
    for location in item["vote"]:
        families = tuple((pair[0], pair[1]) for pair in location["families"])
        votes.append(
            pages.VotedLocation(location["path"], location["line"], families, location["agreeing"], location["samples"], location["counts"])
        )
    # fmt: off
    return pages.ExampleRun(
        _string(item.get("arm"), "example run arm"), _sha(item.get("book_digest"), "book digest"), item["change"], rows,
        item["record"], answers, votes, annotation)
    # fmt: on


def _render(run: pages.ExampleRun) -> bytes:
    try:
        return pages.render_page(run).encode()
    except Exception as error:  # noqa: BLE001
        raise BundleError(f"example record cannot be rendered ({type(error).__name__})") from None


def _sources(value: object) -> dict[str, str]:
    result: dict[str, str] = {}
    for path, digest in _object(value, "source_digests").items():
        relative = PurePosixPath(path)
        if relative.is_absolute() or ".." in relative.parts or not path or "\0" in path:
            raise BundleError("source_digests contains an unsafe path")
        result[path] = _sha(digest, "source digest")
    return result


def load(directory: Path | str, example: str, arm: str) -> LoadedExample:
    directory = Path(directory)
    manifest, entry, arm_record = _manifest(directory, example, arm)
    content_id = _sha(entry.get("content_id"), "content_id")
    payload, body = _read_json(directory / "examples" / f"{content_id}.json", "example record")
    canonical = _canonical(payload)
    schema = _integer(payload.get("schema_version"), "example schema version")
    if hashlib.sha256(body).hexdigest() != content_id or body != canonical or schema != SCHEMA_VERSION:
        raise BundleError("example record digest or schema does not match")
    run = _example_run(payload.get("run"))
    inputs = {key: _string(value, "input value") for key, value in _object(payload.get("inputs"), "example inputs").items()}
    rendered = _render(run)
    try:
        shown = dict(pages.shown_inputs(run))
    except Exception as error:  # noqa: BLE001
        raise BundleError(f"example inputs cannot be rendered ({type(error).__name__})") from None
    if payload.get("example_id") != example or payload.get("arm") != arm or run.arm != arm:
        raise BundleError("example and arm do not agree across the bundle")
    if run.change.get("case_id") != example and run.change.get("id") != example:
        raise BundleError("example record names another change")
    if run.book_digest != manifest.get("book_digest") or shown != inputs:
        raise BundleError("book digest or stored rendered inputs do not agree")
    try:
        page = (directory / "pages" / f"{content_id}.md").read_bytes()
    except OSError as error:
        raise BundleError(f"page is unreadable ({type(error).__name__})") from None
    if hashlib.sha256(page).hexdigest() != _sha(entry.get("page_digest"), "page digest") or page != rendered:
        raise BundleError("page digest or rendering does not match")
    model = _object(manifest.get("model"), "run.json model")
    return LoadedExample(directory, arm_record, model, content_id, run, inputs, _sources(payload.get("source_digests")), page)


def _git(checkout: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(checkout), *args], check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise BundleError(f"checkout could not be verified ({type(error).__name__})") from None


def _verify_checkout(loaded: LoadedExample, checkout: Path) -> str:
    expected = _string(loaded.run.change.get("head"), "stored head")
    if _git(checkout, "rev-parse", "HEAD") != expected or _git(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise BundleError("checkout is not at the stored head and clean")
    try:
        root = checkout.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise BundleError(f"checkout could not be verified ({type(error).__name__})") from None
    for relative, expected_digest in loaded.source_digests.items():
        try:
            source = (root / relative).resolve()
        except (OSError, RuntimeError, ValueError) as error:
            raise BundleError(f"stored source could not be verified ({type(error).__name__})") from None
        if not source.is_relative_to(root):
            raise BundleError(f"stored source escapes the checkout for {relative}")
        try:
            body = source.read_bytes()
        except (OSError, ValueError) as error:
            raise BundleError(f"stored source could not be verified ({type(error).__name__})") from None
        if hashlib.sha256(body).hexdigest() != expected_digest:
            raise BundleError(f"stored source digest does not match for {relative}")
    return f"{loaded.run.change.get('repo')}@{expected}"


def _program(loaded: LoadedExample, checkout: Path) -> tuple[hp.HuntProgram, Mapping[str, Any]]:
    mask = tuple(_string(item, "arm mask value") for item in _array(loaded.arm_record.get("mask"), "arm mask"))
    config = _object(loaded.arm_record.get("program"), "arm program")
    if config.get("kind") != "HuntProgram":
        raise BundleError("arm has an unsupported program kind")
    tools_enabled = _boolean(config.get("tools"), "program tools")
    max_iters = _integer(config.get("max_iters"), "program max_iters", 1)
    _integer(config.get("provider_call_ceiling"), "provider-call ceiling", sampling.SAMPLES)
    if list(mask) != loaded.run.record.get("mask"):
        raise BundleError("arm mask does not agree with the example record")
    program = hp.HuntProgram(mask=mask, tools=hp.repository_tools(checkout) if tools_enabled else (), max_iters=max_iters)
    try:
        program.load_state(_object(config.get("state"), "program state"))
    except Exception as error:  # noqa: BLE001
        raise BundleError(f"program state could not be loaded ({type(error).__name__})") from None
    if hp.program_id(program, mask=mask) != _sha(config.get("program_id"), "program ID"):
        raise BundleError("reconstructed program ID does not match")
    if tools_enabled:
        program.bind(checkout)
    return program, config


def _answer_record(answer: Any) -> dict[str, Any]:
    names: list[str] = ["sample", "findings", "raw", "failed", "failure", "source", "usd", "calls", "dspy_cache_hits"]  # fmt: skip
    names += ["stored", "model_version", "request_digest", "answer_key", "response_model", "parse_failed", "loop_parse_failed"]  # fmt: skip
    return cast(dict[str, Any], json.loads(json.dumps({name: getattr(answer, name, None) for name in names}, sort_keys=True, default=str)))


def _fresh(record: Mapping[str, Any]) -> bool:
    if record.get("source") != "model" or _integer(record.get("dspy_cache_hits"), "DSPy cache hits", 0) != 0:
        return False
    return _integer(record.get("calls"), "provider calls", 0) >= 1


class _Atomic:
    def matches(self, destination: Path, body: bytes) -> bool:
        try:
            existing = destination.read_bytes()
        except FileNotFoundError:
            return False
        except OSError as error:
            raise BundleError(f"attempt file is unreadable ({type(error).__name__})") from None
        if existing != body:
            raise BundleError(f"create-only conflict at {destination.name}")
        return True

    def stage(self, directory: Path, destination: Path, body: bytes, staged: dict[Path, Path]) -> None:
        descriptor, name = tempfile.mkstemp(prefix=".attempt-", dir=directory)
        staged[destination] = Path(name)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())

    def publish(self, destination: Path, body: bytes, staged: Mapping[Path, Path]) -> None:
        if destination not in staged:
            return
        try:
            os.link(staged[destination], destination)
        except FileExistsError:
            if destination.read_bytes() != body:
                raise BundleError(f"create-only conflict at {destination.name}") from None

    def sync(self, directory: Path) -> None:
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _publish_pair(record: Path, record_body: bytes, page_path: Path, page_body: bytes) -> None:
    record.parent.mkdir(parents=True, exist_ok=True)
    atomic = _Atomic()
    artifacts = ((page_path, page_body), (record, record_body))
    present = {destination: atomic.matches(destination, body) for destination, body in artifacts}
    if present[record] and not present[page_path]:
        raise BundleError("completion marker exists without its page")
    if present[record]:
        return
    staged: dict[Path, Path] = {}
    try:
        for destination, body in artifacts:
            if not present[destination]:
                atomic.stage(record.parent, destination, body, staged)
        atomic.publish(page_path, page_body, staged)
        atomic.sync(record.parent)
        atomic.publish(record, record_body, staged)
        atomic.sync(record.parent)
    finally:
        for temporary in staged.values():
            temporary.unlink(missing_ok=True)


def _publish(loaded: LoadedExample, answers: Sequence[Any], ceiling: float, model: Mapping[str, Any]) -> PublishedAttempt:
    records = [_answer_record(answer) for answer in answers]
    if len(records) != sampling.SAMPLES:
        raise BundleError("rerun did not return exactly three answers")
    all_fresh = all(_fresh(record) for record in records)
    status, failure = ("complete", None) if all_fresh else ("failed", "non_fresh_samples")
    call_ceiling = _object(loaded.arm_record.get("program"), "arm program")["provider_call_ceiling"]
    if sum(_integer(record["calls"], "provider calls", 0) for record in records) > call_ceiling:
        raise BundleError("rerun exceeded its recorded provider-call ceiling")
    filled = pages.page_inputs(answers)
    spent = sum(_number(record.get("usd") or 0, "answer spend", 0) for record in records)
    run_args = (loaded.run.arm, loaded.run.book_digest, loaded.run.change, loaded.run.rows)
    run = pages.ExampleRun(*run_args, {**loaded.run.record, "usd": spent}, filled.answers, filled.vote, loaded.run.annotation)
    # fmt: off
    payload = dict(
        schema_version=SCHEMA_VERSION, original_content_id=loaded.content_id,
        example_id=loaded.run.change.get("case_id") or loaded.run.change.get("id"), arm=loaded.run.arm, model=model,
        status=status, failure=failure,
        authorization_ceiling_usd=ceiling, measured_usd=spent, answers=records,
        vote=[asdict(location) for location in filled.vote], run=asdict(run))
    # fmt: on
    body = _canonical(payload)
    page_body = _render(run)
    attempt_id = hashlib.sha256(body).hexdigest()
    destination = loaded.directory / "reruns" / loaded.content_id
    _publish_pair(destination / f"{attempt_id}.json", body, destination / f"{attempt_id}.md", page_body)
    return PublishedAttempt(attempt_id, status)


def rerun(
    directory: Path | str,
    example: str,
    arm: str,
    checkout: Path | str,
    ceiling: float,
    *,
    announce: Callable[[str], None],
) -> PublishedAttempt:
    if type(ceiling) not in (int, float) or not math.isfinite(ceiling) or ceiling < 0:
        raise BundleError("authorization ceiling is not finite and non-negative")
    loaded, checkout = load(directory, example, arm), Path(checkout)
    checkout_identity = _verify_checkout(loaded, checkout)
    program, config = _program(loaded, checkout)
    model = loaded.model
    if model.get("adapter") != "chat":
        raise BundleError("run has an unsupported adapter")
    _string(model.get("name"), "model name")
    _string(model.get("version"), "model version")
    _number(model.get("temperature"), "model temperature")
    _integer(model.get("max_tokens"), "model max_tokens", 1)
    announce(
        f"rerun: model={model['name']} samples=3 provider_call_ceiling={config['provider_call_ceiling']} "
        f"authorization_ceiling_usd={ceiling}"
    )
    previous_cache = dspy.cache
    try:
        with tempfile.TemporaryDirectory(prefix="ousast-rerun-cache-") as temporary:
            dspy.configure_cache(enable_disk_cache=True, enable_memory_cache=True, disk_cache_dir=temporary)
            lm = _build_lm(
                str(model["name"]), cache_dir=Path(temporary),
                temperature=float(model["temperature"]), max_tokens=int(model["max_tokens"]))  # fmt: skip
            with dspy.context(lm=lm, adapter=dspy.ChatAdapter()):
                answers = sampling.ask(
                    program, loaded.inputs, k=sampling.SAMPLES, store=None, model_version=str(model["version"]),
                    checkout=checkout_identity if config["tools"] else None)  # fmt: skip
    finally:
        dspy.cache = previous_cache
    return _publish(loaded, answers, float(ceiling), model)
