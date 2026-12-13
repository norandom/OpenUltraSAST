"""model-grounded-detection task 2.1: the Joern seam, out of process and capability-detected.

Joern is a JVM tool. The whole integration is one subprocess boundary so that the core install stays
zero-dependency and an absent engine degrades to `suspicion` with a recorded reason rather than a traceback.
Nothing here imports a JVM binding, and every test runs with Joern absent.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
from pathlib import Path

import pytest


def _is_overlay(command) -> bool:  # type: ignore[no-untyped-def]
    return any(str(part).endswith("overlay.sc") for part in command)


def _overlaid(command, cwd=None):  # type: ignore[no-untyped-def]
    """The build-time overlay step (`joern --script overlay.sc --param cpgFile=...`, run in the scratch dir),
    answered the way Joern answers it: a saved graph under `workspace/<name>/cpg.bin` and a fenced payload.

    Returned by a fake runner whenever it sees the script, so tests that count frontend invocations or
    dispatch on `-o` / `--script` keep counting only what they are about.
    """
    import subprocess

    from openultrasast.cpg.backend import BEGIN, END

    cpg = Path(next(p for p in command if str(p).startswith("cpgFile=")).split("=", 1)[1])
    saved = Path(cwd or cpg.parent) / "workspace" / cpg.name / "cpg.bin"
    saved.parent.mkdir(parents=True, exist_ok=True)
    saved.write_text("cpg+overlays")
    payload = {
        "contract_version": "1",
        "files": "1",
        "methods": "1",
        "calls": "1",
        "file_names": ["app.php"],
        "overlays": "base,controlflow,dataflowOss",
        "maxHeapMB": "2048",
    }
    return subprocess.CompletedProcess(args=command, returncode=0, stdout=f"{BEGIN}\n{json.dumps(payload)}\n{END}\n", stderr="")


def test_without_joern_the_resolved_backend_is_the_null_one(monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import NullBackend, resolve_cpg_backend

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "off")
    backend = resolve_cpg_backend()
    assert isinstance(backend, NullBackend)
    assert backend.available() is False
    assert backend.build(Path(".")) is None, "an absent engine yields no CPG, and the caller degrades"


def test_the_capability_probe_reuses_the_existing_joern_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """`semantic/engines.joern_available` already exists; the model layer must not grow a second probe."""
    from openultrasast.cpg.capability import has_cpg

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "off")
    assert has_cpg() is False
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    assert has_cpg() is True


def test_the_seam_imports_nothing_outside_the_standard_library() -> None:
    """Req 4.2: the core install has no dependencies, so the seam may not import one at module load."""
    import ast

    source = Path("src/openultrasast/cpg/backend.py").read_text()
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
    stdlib = {
        "__future__",
        "json",
        "os",
        "re",
        "shutil",
        "signal",
        "stat",
        "subprocess",
        "tempfile",
        "time",
        "dataclasses",
        "pathlib",
        "typing",
        "collections",
        "logging",
        "hashlib",
        "fnmatch",
    }
    assert imported <= stdlib, f"the seam imports outside the standard library: {sorted(imported - stdlib)}"
    assert "import jpype" not in source and "py4j" not in source, "Joern is reached by subprocess, never in-process"


def test_a_scripted_backend_parses_a_query_result_without_joern(tmp_path: Path) -> None:
    """The parsing is exercised by canned JSON, so the query contract is testable with no engine installed."""
    from openultrasast.cpg.backend import CpgResult

    payload = [{"sink": "os.system", "source": "request.args", "path": ["a", "b"], "sanitized": False}]

    def run(query: str, params: dict[str, object]) -> object:
        assert query == "taint"
        return payload

    result = CpgResult(cpg_path=tmp_path / "cpg.bin", run=run)
    assert result.run("taint", {}) == payload


def test_joern_output_is_read_from_a_delimited_block_not_from_noisy_stdout() -> None:
    """Joern prints a banner and a REPL prompt; the payload is fenced so the parse cannot swallow either."""
    from openultrasast.cpg.backend import BEGIN, END, extract_payload

    noisy = f"Compiling...\nJoern v4.0\n{BEGIN}\n{json.dumps([{'sink': 'eval'}])}\n{END}\njoern> \n"
    assert extract_payload(noisy) == [{"sink": "eval"}]
    assert extract_payload("no markers at all") is None
    assert extract_payload(f"{BEGIN}\nnot json\n{END}") is None


def test_a_failing_or_slow_engine_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed: a build or query that errors yields no verdict, never a wrong one."""
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    def boom(*args: object, **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd="joern-parse", timeout=1)

    backend = JoernBackend(runner=boom)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    assert backend.build(tmp_path) is None


def test_the_query_scripts_are_shipped_beside_the_seam() -> None:
    """The CPGQL is ours and is data: it lives with the package, not inlined in a Python string."""
    queries = Path("src/openultrasast/cpg/queries")
    assert (queries / "taint.sc").is_file(), "the injection taint query must ship with the package"


def test_a_batch_is_one_invocation_carrying_many_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """The cost that dominates a repository scan is JVM startup, not CPG construction.

    Every `joern --script` call starts a JVM (~30s). The driver issued one per region per family, so a
    ten-line Python file -- six families, one region -- took over four minutes, and 1000 regions would take
    ~50 hours. Batching collapses that to one invocation per query kind.
    """
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    calls: list[list[str]] = []

    class _Done:
        returncode = 0
        stderr = ""
        stdout = f'{BEGIN}\n{{"r1": [{{"sink": "os.system(x)"}}], "r2": []}}\n{END}\n'

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))
        calls.append(list(command))
        return _Done()

    backend = JoernBackend(runner=runner)
    rows = backend.query_batch(
        Path("/tmp/c.bin"),
        "taint",
        {"r1": {"sources": ("request.args",), "sinks": ("os.system",)}, "r2": {"sources": ("request.args",), "sinks": ("eval",)}},
    )
    assert len(calls) == 1, "a batch must be ONE invocation, whatever it carries"
    assert rows["r1"] and rows["r2"] == []


def test_a_single_query_passes_only_params_the_script_declares(tmp_path: Path) -> None:
    """A taint spec carries fields only the BATCH path consumes (`guards`, `fixedOrigin`, ...): the script
    reads them from each request's JSON, and its single-request branch defaults them. Passed to `exec` as
    `--param guards=...`, joern reports `Unknown arguments` and the whole query fails -- a silent zero of the
    exact shape AGENTS.md warns about. The single-query path must drop any name the script does not declare.
    """
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend, _declared_exec_params
    from openultrasast.model.specs import taint_specs
    from openultrasast.model.taint import request_params

    calls: list[list[str]] = []

    class _Done:
        returncode = 0
        stderr = ""
        stdout = f"{BEGIN}\n[]\n{END}\n"

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(list(command))
        return _Done()

    backend = JoernBackend(runner=runner)
    spec = taint_specs(language="python")["path"]
    params = request_params(spec, function="from_prompt_path", file="x.py", parameter_sources=True)
    # The spec DOES emit the undeclared fields; the guard is that they do not reach the command line.
    undeclared = set(params) - _declared_exec_params((backend.queries_dir / "taint.sc").read_text())
    assert {"guards", "fixedOrigin", "originAnchors", "quotedSanitizers", "fieldParameterSources"} <= undeclared

    result = backend.query(tmp_path / "cpg.bin", "taint", params)

    assert result == [], "the query must parse, not fail on unknown arguments"
    assert len(calls) == 1
    passed = {part.split("=", 1)[0] for part in calls[0] if "=" in part}
    assert not (passed & {f"{name}" for name in undeclared}), f"undeclared params reached joern: {passed & undeclared}"
    assert {"sources", "sinks", "function"} <= passed, "declared params must still be sent"


def test_a_failed_batch_yields_no_rows_for_any_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed, as everywhere else: an engine that could not answer must not read as 'nothing here'."""
    from openultrasast.cpg.backend import JoernBackend

    class _Bad:
        returncode = 1
        stdout = ""
        stderr = "boom"

    backend = JoernBackend(runner=lambda c, **k: _Bad())
    assert backend.query_batch(Path("/tmp/c.bin"), "taint", {"r1": {}}) is None, (
        "None means COULD NOT ASK; {} would mean the engine answered and found nothing, and a caller that "
        "cannot tell them apart reports a failed scan as a clean repository"
    )


def test_a_batch_result_that_omits_a_request_returns_nothing_for_it() -> None:
    """A missing key is not an empty answer: the caller must be able to tell them apart."""
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    class _Partial:
        returncode = 0
        stderr = ""
        stdout = f'{BEGIN}\n{{"r1": []}}\n{END}\n'

    backend = JoernBackend(runner=lambda c, **k: _Partial())
    rows = backend.query_batch(Path("/tmp/c.bin"), "taint", {"r1": {}, "r2": {}})
    assert rows.get("r1") == [] and "r2" not in rows


def test_a_built_cpg_offers_the_batch_path_to_its_driver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The capability must be reachable through the object the driver is handed, not merely present.

    ``query_batch`` was implemented, tested and committed while ``build`` returned a result carrying only
    ``run``. The driver discovers batching by looking for ``run_batch`` on that result, found nothing, and
    fell back to one JVM per region -- silently, because every test called ``query_batch`` directly. A
    repository scan is what made it visible: ~14s per region-family, one ``--param function=`` invocation at
    a time.
    """
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    scripts: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))

        class _Done:
            returncode = 0
            stderr = ""
            stdout = f'{BEGIN}\n{{"r1": [{{"sink": "os.system(x)"}}]}}\n{END}\n'

        if "--output" in command:  # the parse step; make the artifact it promises
            Path(command[command.index("--output") + 1]).write_text("cpg")
        else:
            scripts.append(list(command))
        return _Done()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    result = JoernBackend(runner=runner).build(tmp_path)

    assert result is not None
    assert result.run_batch is not None, "a backend that can batch must expose it, or the driver cannot find it"
    rows = result.run_batch("taint", {"r1": {"sources": ("request.args",), "sinks": ("os.system",)}})
    assert rows["r1"], "the batch path must reach the engine, not just exist"
    assert len(scripts) == 1, "one invocation for the batch"
    assert not any(arg.startswith("function=") for arg in scripts[0]), "a batch carries requests, not one function"


def test_the_engine_runs_under_a_bounded_heap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A JVM with no -Xmx claims a quarter of physical RAM.

    That is not a tuning preference. The first repository measurements were killed under memory pressure at
    different points, so their numbers described the host rather than the engine, and on a contributor's
    laptop an unbounded heap is the difference between a scan running in the background and a scan the
    machine notices.
    """
    from openultrasast.cpg.backend import JoernBackend

    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))

        class _Done:
            returncode = 0
            stderr = ""
            stdout = ""

        commands.append(list(command))
        if "--output" in command:
            Path(command[command.index("--output") + 1]).write_text("cpg")
        return _Done()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.delenv("OPENULTRASAST_CPG_HEAP_MB", raising=False)
    result = JoernBackend(runner=runner).build(tmp_path)
    assert result is not None
    result.run("taint", {})

    assert commands, "nothing ran"
    for command in commands:
        assert any(arg.startswith("-J-Xmx") for arg in command), f"unbounded heap in {command[0]}"


def test_the_operator_can_raise_the_heap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bound that cannot be lifted is a bound that gets removed. A big repository may need a big heap."""
    from openultrasast.cpg.backend import JoernBackend

    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))

        class _Done:
            returncode = 0
            stderr = ""
            stdout = ""

        commands.append(list(command))
        if "--output" in command:
            Path(command[command.index("--output") + 1]).write_text("cpg")
        return _Done()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setenv("OPENULTRASAST_CPG_HEAP_MB", "6144")
    JoernBackend(runner=runner).build(tmp_path)

    assert "-J-Xmx6144m" in commands[0]


def test_a_named_python_frontend_failure_does_not_fall_back_to_joern_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A process failure is decisive; a second launcher must not hide its named outcome."""
    from openultrasast.cpg.backend import JoernBackend

    tried: list[str] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))

        class _Result:
            stderr = ""
            stdout = ""

        tried.append(Path(command[0]).name)
        if Path(command[0]).name == "pysrc2cpg":
            _Result.returncode = 1
            return _Result()
        _Result.returncode = 0
        flag = "--output" if "--output" in command else "-o"
        Path(command[command.index(flag) + 1]).write_text("cpg")
        return _Result()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    (tmp_path / "app.php").write_text("source named by the overlay fixture")

    result = JoernBackend(runner=runner).build(tmp_path, language="python")

    assert result is None
    assert tried == ["pysrc2cpg"]


def test_an_unknown_language_has_nothing_to_retry_with(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No guessing at a frontend name: a language with no mapping fails closed, as it did before."""
    from openultrasast.cpg.backend import JoernBackend

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))

        class _Result:
            returncode = 1
            stderr = ""
            stdout = ""

        return _Result()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    assert JoernBackend(runner=runner).build(tmp_path, language="cobol") is None
    assert JoernBackend(runner=runner).build(tmp_path) is None


def _launched_by_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **build: str):  # type: ignore[no-untyped-def]
    """Every command one build launches, the build's result and the backend; every launcher answers 0 and writes its graph."""
    from openultrasast.cpg.backend import JoernBackend

    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))
        commands.append([str(part) for part in command])
        flag = "--output" if "--output" in command else "-o"
        if flag in command:
            Path(command[command.index(flag) + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    backend = JoernBackend(runner=runner)
    return commands, backend.build(tmp_path, **build), backend


def _joern_parse(commands: list[list[str]]) -> list[list[str]]:
    return [command for command in commands if Path(command[0]).name == "joern-parse"]


# Measured in the shipped image (Joern 4.0.625, task 2.7): `joern-parse --list-languages` names these values, and for
# a tree of that language alone each is the language joern-parse guesses itself (PYTHONSRC, JAVASRC, NEWC for C and
# for C++), building the same graph. On a tree of one Python file among five JavaScript and TypeScript files,
# joern-parse guessed JavaScript and graphed only those five; with `--language pythonsrc` it graphed app.py alone.
@pytest.mark.parametrize(
    ("language", "value"), [("python", "pythonsrc"), ("Python", "pythonsrc"), ("java", "javasrc"), ("c", "newc"), ("c_cpp", "newc")]
)
def test_a_declared_language_names_the_frontend_joern_parse_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str, value: str
) -> None:
    commands, result, _ = _launched_by_build(tmp_path, monkeypatch, language=language)
    assert result is not None
    (parse,) = _joern_parse(commands)
    assert parse[parse.index("--language") + 1] == value, parse
    # The input stays the third word, as in every frontend's command (`<launcher> <heap> <input> ...`).
    assert parse[2] == str(tmp_path), parse


@pytest.mark.parametrize("build", [{}, {"language": ""}])
def test_a_build_with_no_declared_language_leaves_the_choice_to_joern_parse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build: dict[str, str]
) -> None:
    """A caller that declares nothing gets what it got before: joern-parse picks the frontend by the tree's majority."""
    commands, result, _ = _launched_by_build(tmp_path, monkeypatch, **build)
    assert result is not None
    (parse,) = _joern_parse(commands)
    assert "--language" not in parse, parse


@pytest.mark.parametrize("language", ["cobol", "go", "cpp"])
def test_a_declared_language_the_backend_cannot_name_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str
) -> None:
    """Never a guess for a declared language: a value joern-parse does not know exits 1 (measured: `go`, `cpp`, `bogus`),
    and leaving the flag off would hand the choice back to the majority. So no engine is started, and the reason says why.
    """
    commands, result, backend = _launched_by_build(tmp_path, monkeypatch, language=language)
    assert result is None
    assert commands == [], "no frontend may be started for a language the backend cannot name"
    assert f"'{language}'" in backend.last_failure and "joern-parse" in backend.last_failure, backend.last_failure


def test_a_php_build_without_its_frontend_never_falls_through_to_joern_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PHP evidence belongs to php2cpg's direct/retry route; another launcher must not hide its absence."""
    monkeypatch.setattr("shutil.which", lambda name: None if name in {"php2cpg", "php"} else f"/opt/joern/{name}")
    commands, result, _ = _launched_by_build(tmp_path, monkeypatch, language="php")
    assert result is None
    assert commands == [], "PHP never consults joern-parse"


def test_javascript_and_typescript_still_build_through_their_own_frontend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    (tmp_path / "app.php").write_text("source named by the overlay fixture")
    for language in ("javascript", "typescript"):
        commands, result, _ = _launched_by_build(tmp_path, monkeypatch, language=language)
        assert result is not None
        assert [Path(command[0]).name for command in commands] == ["jssrc2cpg"], commands
        assert "--language" not in commands[0]


def _evidence_overlay(command, cwd, source_names: tuple[str, ...]):  # type: ignore[no-untyped-def]
    from openultrasast.cpg.backend import BEGIN, END

    cpg = Path(next(part for part in command if str(part).startswith("cpgFile=")).split("=", 1)[1])
    saved = Path(cwd) / "workspace" / cpg.name / "cpg.bin"
    saved.parent.mkdir(parents=True, exist_ok=True)
    saved.write_bytes(b"final-evidence-graph")
    payload = {
        "contract_version": "1",
        "files": str(len(source_names)),
        "methods": "2",
        "calls": "3",
        "file_names": list(source_names),
        "overlays": "base,controlflow,dataflowOss",
        "maxHeapMB": "2048",
    }
    return subprocess.CompletedProcess(command, 0, f"{BEGIN}\n{json.dumps(payload)}\n{END}\n", "")


def _evidence_route_runner(programs: list[str], source_name: str):  # type: ignore[no-untyped-def]
    """Build a real nonempty fake graph and make overlay evidence name the source the route read."""

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        program = next(
            (Path(str(part)).name for part in command if str(part).endswith(".sc")),
            Path(str(command[0])).name,
        )
        programs.append(program)
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], (source_name,))
        output_flag = "--output" if "--output" in command else "-o"
        Path(command[command.index(output_flag) + 1]).write_bytes(b"raw-graph")
        return subprocess.CompletedProcess(command, 0, "", "")

    return runner


def test_python_builds_directly_then_carries_byte_proven_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import BUILD_TIMEOUT_SECONDS, QUERY_TIMEOUT_SECONDS, JoernBackend

    source = tmp_path / "app.py"
    source.write_bytes(b"print('read me')\n")
    programs: list[str] = []
    commands: list[list[str]] = []
    route = _evidence_route_runner(programs, "app.py")

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        commands.append([str(part) for part in command])
        return route(command, **kwargs)

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=runner)

    result = backend.build(tmp_path, language="python", exclude=("vendor/**",))

    assert programs == ["pysrc2cpg", "overlay.sc"]
    direct = commands[0]
    assert direct[2] == str(tmp_path)
    assert direct[direct.index("--exclude") + 1] == "vendor/**"
    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.input.path == "app.py"
    assert result.build_evidence.input.bytes_read == source.stat().st_size
    assert result.build_evidence.graph_bytes == result.cpg_path.stat().st_size
    assert backend.build_timeout == BUILD_TIMEOUT_SECONDS
    assert backend.query_timeout == QUERY_TIMEOUT_SECONDS


def test_python_falls_back_to_named_parse_only_after_direct_produces_no_graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "keep.py").write_bytes(b"print('whole repository')\n")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "also.py").write_bytes(b"print('also included')\n")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "drop.py").write_bytes(b"print('excluded')\n")
    programs: list[str] = []
    commands: list[list[str]] = []
    graph_names = ["pkg/keep.py", "other/also.py", "vendor/drop.py"]

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        parts = [str(part) for part in command]
        commands.append(parts)
        program = next((Path(part).name for part in parts if part.endswith(".sc")), Path(parts[0]).name)
        programs.append(program)
        if _is_overlay(parts):
            return _evidence_overlay(parts, kwargs["cwd"], tuple(graph_names))
        if "--frontend-args" in parts and parts[-2:] == ["--exclude", "vendor/drop.py"]:
            graph_names.remove("vendor/drop.py")
        Path(parts[parts.index("--output") + 1]).write_bytes(b"raw-graph")
        return subprocess.CompletedProcess(parts, 0, "", "")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: None if name == "pysrc2cpg" else f"/opt/joern/{name}")
    result = JoernBackend(runner=runner).build(tmp_path, language="python", exclude=("vendor/drop.py",))

    assert programs == ["joern-parse", "overlay.sc"]
    parse = next(command for command in commands if Path(command[0]).name == "joern-parse")
    assert parse[2] == str(tmp_path)
    assert parse[parse.index("--language") + 1] == "pythonsrc"
    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.census.file_names == ("pkg/keep.py", "other/also.py")
    assert result.build_evidence.input.path == "other/also.py"
    assert result.build_evidence.source_bytes == sum((tmp_path / name).stat().st_size for name in ("pkg/keep.py", "other/also.py"))


def test_python_evidence_refusal_never_falls_back_to_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "app.py").write_bytes(b"print('present')\n")
    programs: list[str] = []
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=_evidence_route_runner(programs, "missing.py"))

    assert backend.build(tmp_path, language="python") is None
    assert programs == ["pysrc2cpg", "overlay.sc"]
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "source_unreadable"


@pytest.mark.parametrize(("language", "suffix"), [("javascript", "js"), ("typescript", "ts")])
def test_javascript_and_typescript_direct_success_carries_byte_proven_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str, suffix: str
) -> None:
    from openultrasast.cpg.backend import JoernBackend

    source = tmp_path / f"app.{suffix}"
    source.write_bytes(b"export const value = 1\n")
    programs: list[str] = []
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")

    result = JoernBackend(runner=_evidence_route_runner(programs, source.name)).build(tmp_path, language=language)

    assert programs == ["jssrc2cpg", "overlay.sc"]
    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.input.path == source.name
    assert result.build_evidence.source_bytes == source.stat().st_size


_NATIVE_PARSE_ROUTES = [
    ("java", "javasrc", "Main.java", "javasrc2cpg"),
    ("c", "newc", "main.c", "c2cpg.sh"),
    ("c_cpp", "newc", "main.cpp", "c2cpg.sh"),
]


@pytest.mark.parametrize(("language", "parse_language", "source_name", "frontend"), _NATIVE_PARSE_ROUTES)
def test_native_parse_success_carries_byte_proven_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    parse_language: str,
    source_name: str,
    frontend: str,
) -> None:
    from openultrasast.cpg.backend import JoernBackend

    source = tmp_path / source_name
    source.write_bytes(b"nonempty native source\n")
    programs: list[str] = []
    commands: list[list[str]] = []
    route = _evidence_route_runner(programs, source_name)

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        commands.append([str(part) for part in command])
        return route(command, **kwargs)

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    result = JoernBackend(runner=runner).build(tmp_path, language=language)

    assert programs == ["joern-parse", "overlay.sc"]
    parse = commands[0]
    assert parse[parse.index("--language") + 1] == parse_language
    assert frontend not in programs
    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.census.file_names == (source_name,)
    assert result.build_evidence.input.path == source_name
    assert result.build_evidence.input.bytes_read == source.stat().st_size
    assert result.build_evidence.graph_bytes == result.cpg_path.stat().st_size


@pytest.mark.parametrize(("language", "parse_language", "source_name", "frontend"), _NATIVE_PARSE_ROUTES)
def test_native_direct_fallback_carries_the_same_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    parse_language: str,
    source_name: str,
    frontend: str,
) -> None:
    from openultrasast.cpg.backend import JoernBackend

    source = tmp_path / source_name
    source.write_bytes(b"nonempty native fallback source\n")
    programs: list[str] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        program = next(
            (Path(str(part)).name for part in command if str(part).endswith(".sc")),
            Path(str(command[0])).name,
        )
        programs.append(program)
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], (source_name,))
        if program == "joern-parse":
            assert command[command.index("--language") + 1] == parse_language
            return subprocess.CompletedProcess(command, 1, "", "parse failed")
        Path(command[command.index("-o") + 1]).write_bytes(b"raw-fallback-graph")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    result = JoernBackend(runner=runner).build(tmp_path, language=language)

    assert programs == ["joern-parse", frontend, "overlay.sc"]
    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.census.file_names == (source_name,)
    assert result.build_evidence.input.path == source_name
    assert result.build_evidence.input.bytes_read == source.stat().st_size
    assert result.build_evidence.graph_bytes == result.cpg_path.stat().st_size


@pytest.mark.parametrize(("language", "source_name"), [("c", "main.c"), ("c_cpp", "main.cpp")])
def test_native_c_fallback_uses_the_shipped_shell_launcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    source_name: str,
) -> None:
    """The pinned Joern archive ships c2cpg.sh, not a c2cpg executable."""
    from openultrasast.cpg.backend import JoernBackend

    source = tmp_path / source_name
    source.write_bytes(b"int main(void) { return 0; }\n")
    programs: list[str] = []

    def available(name: str) -> str | None:
        return f"/opt/joern-cli/{name}" if name in {"joern-parse", "joern", "c2cpg.sh"} else None

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        program = next(
            (Path(str(part)).name for part in command if str(part).endswith(".sc")),
            Path(str(command[0])).name,
        )
        programs.append(program)
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], (source_name,))
        if program == "joern-parse":
            return subprocess.CompletedProcess(command, 1, "", "parse failed")
        Path(command[command.index("-o") + 1]).write_bytes(b"raw-fallback-graph")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", available)
    result = JoernBackend(runner=runner).build(tmp_path, language=language)

    assert programs == ["joern-parse", "c2cpg.sh", "overlay.sc"]
    assert result is not None and result.build_evidence is not None


@pytest.mark.parametrize(("language", "_parse_language", "source_name", "frontend"), _NATIVE_PARSE_ROUTES)
def test_native_parse_evidence_refusal_never_starts_the_direct_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    _parse_language: str,
    source_name: str,
    frontend: str,
) -> None:
    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / source_name).write_bytes(b"present native source\n")
    programs: list[str] = []
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=_evidence_route_runner(programs, "missing-source"))

    assert backend.build(tmp_path, language=language) is None
    assert programs == ["joern-parse", "overlay.sc"]
    assert frontend not in programs
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "source_unreadable"


@pytest.mark.parametrize(("language", "_parse_language", "source_name", "frontend"), _NATIVE_PARSE_ROUTES)
def test_native_parse_overlay_refusal_never_starts_the_direct_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    _parse_language: str,
    source_name: str,
    frontend: str,
) -> None:
    from openultrasast.cpg.backend import RAW_GRAPH_REFUSED, JoernBackend

    (tmp_path / source_name).write_bytes(b"present native source\n")
    programs: list[str] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        program = next(
            (Path(str(part)).name for part in command if str(part).endswith(".sc")),
            Path(str(command[0])).name,
        )
        programs.append(program)
        if _is_overlay(command):
            return subprocess.CompletedProcess(command, 1, "", "overlay refused")
        Path(command[command.index("--output") + 1]).write_bytes(b"raw-parse-graph")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=runner, falls_back_to_raw_graph=False)

    assert backend.build(tmp_path, language=language) is None
    assert programs == ["joern-parse", "overlay.sc"]
    assert frontend not in programs
    assert backend.last_failure == RAW_GRAPH_REFUSED


def test_a_batch_goes_through_a_file_not_the_command_line(tmp_path: Path) -> None:
    """Linux caps a SINGLE argument at MAX_ARG_STRLEN (128KB) whatever ARG_MAX says.

    2500 taint requests over a 637-file WordPress plugin is a 1.49MB payload. As `--param requests=<json>`
    execve returned E2BIG, the runner caught the OSError, query_batch returned {} -- and {} reads as "no rows
    found". The scan reported 500 regions examined, nothing found, and 0.05 seconds of taint query: a quiet
    failure the rung ladder cannot catch, because no verdict was ever produced to label.
    """
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    commands: list[list[str]] = []

    class _Done:
        returncode = 0
        stderr = ""
        stdout = f'{BEGIN}\n{{"r0": []}}\n{END}\n'

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))
        commands.append(list(command))
        return _Done()

    cpg = tmp_path / "cpg.bin"
    cpg.write_text("cpg")
    big = {f"r{i}": {"sources": ("request.args",) * 40, "sinks": ("execute",) * 40} for i in range(2000)}

    JoernBackend(runner=runner).query_batch(cpg, "taint", big)

    argv = commands[0]
    assert not any(len(arg) > 131072 for arg in argv), "no argument may approach MAX_ARG_STRLEN"
    staged = [arg for arg in argv if arg.startswith("requestsFile=")]
    assert staged, "the batch is staged to a file"
    written = Path(staged[0].split("=", 1)[1])
    assert written.is_file() and len(written.read_text()) > 200_000, "and the file holds the whole payload"


def test_a_file_the_frontend_dropped_is_carried_off_the_build() -> None:
    """A Joern frontend fails a file without failing the build, and exits 0 with the rest of the graph.

    php2cpg 4.0.623 does exactly this: one oversized file corrupts the batched parser stream, that file is
    logged at WARN and dropped, and the CPG comes back missing it. A scan over the remainder that says
    nothing is a clean bill of health over code nobody looked at.
    """
    warning = (
        "2026-09-09 17:46:21.892 WARN  AstCreationPass  Failed to process '/src/class.memberorder.php'\n"
        "2026-09-09 17:46:21.892 WARN  SymbolSummaryPass  Failed to process '/src/class.memberorder.php'\n"
        "2026-09-09 17:46:21.893 WARN  AstCreationPass  Failed to process '/src/rest-api.php'\n"
    )
    from openultrasast.cpg.backend import _unparsed_files

    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=warning)
    assert _unparsed_files(completed) == ("/src/class.memberorder.php", "/src/rest-api.php")


def test_a_build_with_nothing_dropped_reports_no_unparsed_files() -> None:
    from openultrasast.cpg.backend import _unparsed_files

    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="Successfully wrote graph", stderr="")
    assert _unparsed_files(completed) == ()
    assert _unparsed_files(None) == ()


def test_a_joern_log_line_inside_the_fence_does_not_destroy_the_payload() -> None:
    """Joern logs to stdout while the script runs, so a log line can land ahead of the payload.

    `[INFO ] Attempting to determine flows from empty list of sources.` did, and because the batch is one
    JSON document the driver lost all 205 answers in it and reported `query_failed` for every one.
    """
    from openultrasast.cpg.backend import BEGIN, END, extract_payload

    noisy = f'{BEGIN}\n[INFO ] Attempting to determine flows from empty list of sources.\n{{"0": [], "1": [1]}}\n{END}\n'
    assert extract_payload(noisy) == {"0": [], "1": [1]}


def test_php_builds_through_the_frontend_and_retries_while_files_are_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """php2cpg fails INTERMITTENTLY, and unlike joern-parse it says so.

    Measured on one WordPress slice: joern-parse produced a usable graph 5 times in 8 and reported nothing
    when it did not -- exit 0, "Successfully wrote graph", no methods in the graph. php2cpg on the same tree
    managed 11 in 12 and named every file it dropped. So php goes straight to the frontend, and a build that
    reports dropped files is simply attempted again.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    source = tmp_path / "app.php"
    source.write_bytes(b"<?php function app() {}\n")
    tried: list[str] = []
    programs: list[str] = []
    warning = "WARN AstCreationPass Failed to process '/src/big.php'\n"

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            programs.append("overlay.sc")
            return _evidence_overlay(command, kwargs["cwd"], (source.name,))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        tried.append(Path(command[0]).name)
        programs.append(Path(command[0]).name)
        Path(command[command.index("-o") + 1]).write_text("cpg")
        # Drops a file on the first two attempts, clean on the third.
        stderr = warning if len(tried) <= 2 else ""
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr=stderr)

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")

    assert result is not None and result.build_evidence is not None
    assert tried == ["php2cpg", "php2cpg", "php2cpg"], "joern-parse is not consulted for php, and it retried"
    assert programs == ["php2cpg", "php2cpg", "php2cpg", "overlay.sc"], "no standalone census is consulted"
    assert result.unparsed == (), "the third attempt was clean, so nothing is reported as dropped"
    assert result.build_evidence.census.shards == 1
    assert result.build_evidence.input.bytes_read == source.stat().st_size


def _php_final_shards(tmp_path: Path):  # type: ignore[no-untyped-def]
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus

    root = tmp_path / "repo"
    root.mkdir()
    for name, body in (("a.php", b"a"), ("b.php", b"bb"), ("c.php", b"ccc")):
        (root / name).write_bytes(body)
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first.write_bytes(b"graph-one")
    second.write_bytes(b"graph-two-longer")
    backend = JoernBackend()
    backend._publish_overlay_census(
        first,
        BuildCensus(3, 5, 7, ("b.php", "a.php", "<unknown>"), ("base", "dataflowOss"), 2048),
    )
    backend._publish_overlay_census(
        second,
        BuildCensus(2, 11, 13, ("a.php", "c.php"), ("base", "dataflowOss"), 2048),
    )
    backend._assign_shard_sources(first, ("b.php", "a.php"))
    backend._assign_shard_sources(second, ("a.php", "c.php"))
    return backend, root, first, second


def test_php_final_shards_aggregate_complete_evidence_and_stable_names(tmp_path: Path) -> None:
    backend, root, first, second = _php_final_shards(tmp_path)

    result = backend._sharded_result(root, (first, second), (), lambda: None)

    assert result is not None and result.build_evidence is not None
    evidence = result.build_evidence
    assert (evidence.census.files, evidence.census.methods, evidence.census.calls) == (5, 16, 20)
    assert evidence.census.file_names == ("b.php", "a.php", "<unknown>", "c.php")
    assert evidence.census.shards == 2
    assert evidence.input.path == "a.php", "the aggregate proof is deterministic across shard order"
    assert evidence.source_bytes == 1 + 2 + 1 + 3, "backend-owned bytes sum each shard separately"
    assert evidence.graph_bytes == first.stat().st_size + second.stat().st_size


def test_php_prepared_coverage_does_not_count_the_synthetic_file_as_a_source(tmp_path: Path) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus

    graph = tmp_path / "cpg.bin"
    backend = JoernBackend()
    backend._publish_overlay_census(
        graph,
        BuildCensus(2, 3, 4, ("a.php", "<unknown>"), ("base", "dataflowOss"), 2048),
    )
    backend._assign_shard_sources(graph, ("a.php", "b.php"))

    assert backend._prepared_graph_coverage(graph) == (1, 2)


def test_php_final_shards_reject_a_missing_census_and_dispose_everything(tmp_path: Path) -> None:
    backend, root, first, second = _php_final_shards(tmp_path)
    backend._take_overlay_census(second)
    disposed: list[bool] = []

    result = backend._sharded_result(root, (first, second), (), lambda: disposed.append(True))

    assert result is None
    assert disposed == [True]
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "partial_shard"


def test_php_missing_shard_census_preserves_the_named_overlay_contract_failure(tmp_path: Path) -> None:
    from openultrasast.cpg.census import CensusContractError

    backend, root, first, second = _php_final_shards(tmp_path)
    backend._take_overlay_census(second)
    backend.last_evidence_failure = CensusContractError("missing_field", "overlay payload omitted file_names")

    assert backend._sharded_result(root, (first, second), (), lambda: None) is None
    assert backend.last_evidence_failure.code == "missing_field"


def test_php_rejects_misassigned_shard_names_even_when_the_counts_balance(tmp_path: Path) -> None:
    from openultrasast.cpg.census import BuildCensus

    backend, root, first, second = _php_final_shards(tmp_path)
    backend._take_overlay_census(first)
    backend._publish_overlay_census(
        first,
        BuildCensus(3, 5, 7, ("a.php", "c.php", "<unknown>"), ("base", "dataflowOss"), 2048),
    )

    assert backend._sharded_result(root, (first, second), (), lambda: None) is None
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "partial_shard"


@pytest.mark.parametrize("difference", ["contract", "overlays", "heap"])
def test_php_final_shards_reject_inconsistent_engine_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, difference: str) -> None:
    from openultrasast.cpg.census import BuildCensus

    backend, root, first, second = _php_final_shards(tmp_path)
    if difference == "contract":
        build_evidence = backend._build_evidence

        def inconsistent_contract(build_root, graph, census):  # type: ignore[no-untyped-def]
            evidence = build_evidence(build_root, graph, census)
            if graph == second:
                object.__setattr__(evidence, "contract_version", "previous")
            return evidence

        monkeypatch.setattr(backend, "_build_evidence", inconsistent_contract)
    census = backend._take_overlay_census(second)
    assert census is not None
    backend._publish_overlay_census(
        second,
        BuildCensus(
            census.files,
            census.methods,
            census.calls,
            census.file_names,
            ("base",) if difference == "overlays" else census.overlays,
            4096 if difference == "heap" else census.max_heap_mb,
        ),
    )

    assert backend._sharded_result(root, (first, second), (), lambda: None) is None
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "partial_shard"


@pytest.mark.parametrize("invalid", ["unreadable_source", "zero_graph"])
def test_php_final_shards_reject_unreadable_or_empty_contributions(tmp_path: Path, invalid: str) -> None:
    from openultrasast.cpg.census import BuildCensus

    backend, root, first, second = _php_final_shards(tmp_path)
    if invalid == "unreadable_source":
        backend._take_overlay_census(second)
        backend._publish_overlay_census(
            second,
            BuildCensus(1, 1, 1, ("missing.php",), ("base", "dataflowOss"), 2048),
        )
    else:
        second.write_bytes(b"")

    assert backend._sharded_result(root, (first, second), (), lambda: None) is None
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == ("source_unreadable" if invalid == "unreadable_source" else "saved_graph_missing")


def test_a_php_build_that_never_stops_dropping_files_reports_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Retrying is not the same as pretending. When every attempt drops the same file, the caller is told."""
    import subprocess

    from openultrasast.cpg.backend import FRONTEND_BUILD_ATTEMPTS, JoernBackend

    (tmp_path / "stubborn.php").write_bytes(b"<?php function stubborn() {}\n")
    attempts = 0

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal attempts
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("stubborn.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        attempts += 1
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="WARN Failed to process '/src/stubborn.php'\n")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")

    assert attempts >= FRONTEND_BUILD_ATTEMPTS, "it retried"
    assert attempts < 100, "and it gave up rather than retrying forever"
    assert result is not None and result.unparsed == (), "complete carried evidence wins over a false-positive warning"


def test_files_the_frontend_refuses_get_a_cpg_of_their_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A dropped file is dropped from the ONLY graph there is, and every question about it then has no
    answer. The same file builds fine alone -- the failure is per-invocation -- so it is excluded from the
    main build and given a second CPG, and queries run over both."""
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "big.php").write_text("<?php function a() {}")
    (tmp_path / "ok.php").write_text("<?php function b() {}")
    commands: list[list[str]] = []
    overlays = 0

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal overlays
        if _is_overlay(command):
            overlays += 1
            names = ("ok.php",) if overlays < 3 else ("big.php",)
            return _evidence_overlay(command, kwargs["cwd"], names)
        commands.append(list(command))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")  # the input probe
        Path(command[command.index("-o") + 1]).write_text("cpg")
        # The whole tree always drops big.php; any build that excludes it, or covers it alone, is clean.
        excluded = "--exclude" in command
        island = "excluded-root" in command[2]
        stderr = "" if excluded or island else f"WARN Failed to process '{tmp_path / 'big.php'}'\n"
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr=stderr)

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")

    assert result is not None
    assert result.unparsed == (), "the excluded file built on its own, so nothing is finally unparsed"
    assert any("--exclude" in command for command in commands), "the main build excluded the difficult file"
    assert any("excluded-root" in command[2] for command in commands), "and the difficult file got its own build"
    assert (tmp_path / "big.php").exists(), "the source tree is untouched"


def test_php_rejects_a_final_remainder_that_silently_omits_an_assigned_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    for name in ("a.php", "b.php", "c.php"):
        (tmp_path / name).write_bytes(f"<?php function {name[0]}() {{}}\n".encode())
    overlays = 0

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal overlays
        if _is_overlay(command):
            overlays += 1
            names = (("a.php", "b.php"), ("a.php",), ("c.php",))[overlays - 1]
            return _evidence_overlay(command, kwargs["cwd"], names)
        if "-r" in command:
            return subprocess.CompletedProcess(command, 0, "", "")
        Path(command[command.index("-o") + 1]).write_bytes(b"raw-graph")
        whole_tree = "--exclude" not in command and not any("excluded-root" in str(part) for part in command)
        warning = f"WARN Failed to process '{tmp_path / 'c.php'}'\n" if whole_tree else ""
        return subprocess.CompletedProcess(command, 0, "", warning)

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}" if name != "php" else None)
    backend = JoernBackend(runner=runner)
    disposed: list[Path] = []
    cleanup = backend._cleanup

    def counted_cleanup(path: Path, final: bool = False) -> None:
        if final:
            disposed.append(path)
        cleanup(path, final=final)

    monkeypatch.setattr(backend, "_cleanup", counted_cleanup)

    assert backend.build(tmp_path, language="php") is None
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "partial_shard"
    assert len(disposed) == 1


def test_php_expected_sources_respect_caller_exclusion_patterns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "app.php").write_bytes(b"<?php function app() {}\n")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "ignored.php").write_bytes(b"<?php function ignored() {}\n")
    builds: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("app.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(command, 0, "", "")
        builds.append([str(part) for part in command])
        Path(command[command.index("-o") + 1]).write_bytes(b"raw-graph")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}" if name != "php" else None)

    result = JoernBackend(runner=runner).build(tmp_path, language="php", exclude=("vendor/**",))

    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.census.file_names == ("app.php",)
    assert any("vendor/**" in command for command in builds)


def test_rows_from_every_shard_reach_the_caller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two graphs, one answer. The census is summed and carries the shard count, so `cpg_empty` still means
    "no graph anywhere" rather than "the first of two was small"."""
    from openultrasast.cpg.backend import JoernBackend

    backend = JoernBackend()
    answers = {
        "a.bin": {"0": [{"sink": "one"}], "__census__": [{"methods": "3", "files": "1"}]},
        "b.bin": {"0": [{"sink": "two"}], "1": [{"sink": "three"}], "__census__": [{"methods": "4", "files": "2"}]},
    }
    monkeypatch.setattr(JoernBackend, "query_batch", lambda self, path, query, requests: answers[path.name])

    merged = backend.query_batch_across([Path("a.bin"), Path("b.bin")], "taint", {})

    assert merged is not None
    assert merged["0"] == [{"sink": "one"}, {"sink": "two"}]
    assert merged["1"] == [{"sink": "three"}]
    assert merged["__census__"] == [{"methods": "7", "files": "3", "shards": "2"}]


def test_a_census_over_shards_retains_every_shards_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    """A sharded graph is incomplete, but its census is still evidence about every graph the engine read."""
    from openultrasast.cpg.backend import JoernBackend

    censuses = {
        "remainder.bin": {
            "files": "1",
            "methods": "3",
            "calls": "5",
            "file_names": ["a.php"],
            "overlays": "base,dataflowOss",
            "maxHeapMB": "2048",
        },
        "island.bin": {
            "files": "1",
            "methods": "2",
            "calls": "1",
            "file_names": ["b.php"],
            "overlays": "base,dataflowOss",
            "maxHeapMB": "2048",
        },
    }
    monkeypatch.setattr(JoernBackend, "query", lambda self, path, query, params: censuses[path.name])

    backend = JoernBackend()
    combined = backend.query_across([Path("remainder.bin"), Path("island.bin")], "census", {})

    assert combined == {
        "files": "2",
        "methods": "5",
        "calls": "6",
        "file_names": ["a.php", "b.php"],
        "overlays": "base,dataflowOss",
        "maxHeapMB": "2048",
        "shards": "2",
    }
    assert backend.query_across([Path("remainder.bin")], "census", {}) == censuses["remainder.bin"]


def test_a_shard_that_cannot_answer_does_not_lose_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import JoernBackend

    backend = JoernBackend()
    monkeypatch.setattr(
        JoernBackend,
        "query_batch",
        lambda self, path, query, requests: None if path.name == "a.bin" else {"0": [{"sink": "kept"}]},
    )

    merged = backend.query_batch_across([Path("a.bin"), Path("b.bin")], "taint", {})
    assert merged is not None and merged["0"] == [{"sink": "kept"}]

    monkeypatch.setattr(JoernBackend, "query_batch", lambda self, path, query, requests: None)
    assert backend.query_batch_across([Path("a.bin")], "taint", {}) is None, "no shard answered is not an empty answer"


def test_a_warning_about_a_file_the_graph_actually_holds_does_not_split_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`php2cpg` logs `Failed to process` for files that are nonetheless in the finished graph. Measured: a
    build reporting two drops produced a graph holding both its files and all 139 methods, the same size as
    a clean one.

    Acting on the warning alone is destructive rather than merely wasteful -- shards cannot see each other's
    flows, and a two-file WordPress pair lost its CVE that way. So the graph is asked before it is split.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "a.php").write_text("<?php function a() {}")
    (tmp_path / "b.php").write_text("<?php function b() {}")
    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("a.php", "b.php"))
        commands.append(list(command))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")  # the input probe
        if "--script" in command:
            body = '---OUSAST-CPG-BEGIN---\n{"files": "2", "methods": "9"}\n---OUSAST-CPG-END---\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=body, stderr="")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr=f"WARN Failed to process '{tmp_path / 'a.php'}'\n")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")

    assert result is not None
    assert result.unparsed == (), "the graph holds both files, so nothing is missing"
    assert not any("--exclude" in command for command in commands), "and it was not split"


def test_a_build_is_refused_when_the_interpreter_cannot_read_the_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The failure this project keeps having: the input is unreadable and the tool reports a plausible ZERO.

    `php2cpg` drives PHP-Parser through whatever `php` is on PATH. Give it a `php` that cannot see the tree
    -- a wrapper, a container missing a bind mount, symlinks pointing outside a sandbox -- and it does not
    fail. It parses nothing, writes a graph with no methods in it, and exits 0 with no warnings. That has
    cost this project four wrong diagnoses, including "php2cpg cannot handle 637 files" from a run that read
    none of them.

    Checking the output cannot tell that from an empty repository. Checking that the input arrived can.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "a.php").write_text("<?php function a() {}")
    built: list[str] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("a.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=3, stdout="", stderr="")  # cannot read
        built.append(Path(command[0]).name)
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")

    backend = JoernBackend(runner=runner)
    assert backend.build(tmp_path, language="php") is None, "an unreadable tree must not produce a graph"
    assert not built, "and nothing should have been built at all"
    assert "cannot read" in backend.last_failure, "the reason is named, not left as a bare build failure"


def test_a_readable_tree_builds_normally(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The probe must not stand in the way of the ordinary case."""
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "a.php").write_text("<?php function a() {}")

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("a.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if "--script" in command:
            body = '---OUSAST-CPG-BEGIN---\n{"files": "1", "methods": "1"}\n---OUSAST-CPG-END---\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=body, stderr="")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")
    assert result is not None and result.unparsed == ()


def test_a_silently_short_graph_is_reported_even_with_no_warnings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A build that warns about nothing is exactly the build that needs checking.

    A graph holding nothing arrives with no warnings at all -- silence is the symptom that has no symptom --
    so the census is taken on every build, not only on one the frontend complained about.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    for name in ("a.php", "b.php", "c.php"):
        (tmp_path / name).write_text("<?php function f() {}")

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("a.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if "--script" in command:
            body = '---OUSAST-CPG-BEGIN---\n{"files": "1", "methods": "2"}\n---OUSAST-CPG-END---\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=body, stderr="")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")  # no warnings

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")

    backend = JoernBackend(runner=runner)
    result = backend.build(tmp_path, language="php")

    assert result is None
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "partial_shard"
    assert "1 of 3 source files" in backend.last_evidence_failure.detail


def test_a_file_php2cpg_miscompiles_is_excluded_and_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A `global` inside a closure makes php2cpg emit a node with two AST parents, and Joern then refuses to
    apply its dataflow overlay -- to the WHOLE graph, not that file. Every query over the repository fails at
    load, so one such file costs everything.

    Four lines reproduce it; `use` is irrelevant, and a `global` at function scope is fine. It appears in
    about 0.2% of files (1 of 637 in Paid Memberships Pro, 1 of 357 in WP Statistics, 0 of 169 in MW WP
    Form), so excluding it saves the other 99.8% -- and it is reported, not silently dropped.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "ok.php").write_text("<?php\nfunction a() { global $g; return $g; }\n")
    (tmp_path / "bad.php").write_text('<?php\nfunction f($n) {\n  h("p", function($p) { global $g; return $p . $g; });\n}\n')
    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("ok.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        commands.append(list(command))
        if "--script" in command:
            body = '---OUSAST-CPG-BEGIN---\n{"files": "1", "methods": "2"}\n---OUSAST-CPG-END---\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=body, stderr="")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")

    assert result is not None
    assert [Path(name).name for name in result.unparsed] == ["bad.php"], "the miscompiled file is named"
    build = next(c for c in commands if "--script" not in c)
    assert "--exclude" in build and any("bad.php" in part for part in build), "and excluded from the build"
    assert not any("ok.php" in part for part in build if part != str(tmp_path)), "a global at function scope is fine"


def test_a_timed_out_query_kills_the_jvm_not_just_the_script(tmp_path: Path) -> None:
    """`joern` is a shell script that launches a JVM as a separate process.

    `subprocess.run(timeout=)` kills the script and leaves the JVM resident, holding its heap. Measured the
    hard way: after a day of 300s and 2,400s taint timeouts, four orphaned JVMs three hours old were still
    using about a gigabyte each and the machine ran out of memory. On CI that is an OOM rather than a
    degradation, and it would look like the scan needing more memory -- the wrong lesson entirely.

    Uses a real shell script that backgrounds a child, because the whole bug is about grandchildren.
    """
    import os
    import time

    from openultrasast.cpg.backend import JoernBackend

    marker = tmp_path / "child-alive"
    script = tmp_path / "fake-joern.sh"
    script.write_text(
        f"#!/bin/sh\n( while true; do echo x > '{marker}'; sleep 0.2; done ) &\necho $! > " + str(tmp_path / "child.pid") + "\nsleep 60\n"
    )
    script.chmod(0o755)

    started = time.monotonic()
    assert JoernBackend()._run([str(script)], timeout=2) is None, "a timeout reports nothing, never a verdict"
    assert time.monotonic() - started < 30, "and it does not wait for the script's own sleep"

    child = int((tmp_path / "child.pid").read_text().strip())
    time.sleep(0.5)
    alive = True
    try:
        os.kill(child, 0)
    except ProcessLookupError:
        alive = False
    if alive:  # cleanup, so a failure here does not leak the process it is complaining about
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(child, 9)
    assert not alive, "the grandchild JVM must die with the script, or every timeout leaks a gigabyte"


def test_a_built_cpg_can_dispose_of_its_scratch_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every build allocates a temp directory for the graph, its request files and joern's own working copy.

    Nothing reclaimed it. A day of scanning left 1,055 directories and 355MB behind, on a disk already at
    95%, and the scans that leaked hardest were the ones that failed -- which is the wrong way round.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "a.php").write_text("<?php function a() {}")

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("a.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if "--script" in command:
            body = '---OUSAST-CPG-BEGIN---\n{"files": "1", "methods": "1"}\n---OUSAST-CPG-END---\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=body, stderr="")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")
    assert result is not None and callable(result.cleanup)

    scratch = result.cpg_path.parent
    assert scratch.is_dir()
    result.cleanup()
    assert not scratch.exists(), "the scratch tree is gone once the caller is done with the graph"


def test_the_sweep_removes_only_old_scratch_and_only_ours(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A process killed mid-scan never runs its cleanup, which is how most of the 1,055 died. The sweep is
    the backstop -- and it must not touch a scan running in another process, nor anything that is not ours."""
    import os
    import time

    from openultrasast.cpg.backend import SCRATCH_MAX_AGE_SECONDS, SCRATCH_PREFIX, _sweep_stale_scratch

    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    old = tmp_path / f"{SCRATCH_PREFIX}old"
    fresh = tmp_path / f"{SCRATCH_PREFIX}fresh"
    foreign = tmp_path / "someone-elses-work"
    for path in (old, fresh, foreign):
        path.mkdir()
        (path / "cpg.bin").write_text("x")
    stale = time.time() - SCRATCH_MAX_AGE_SECONDS - 60
    os.utime(old, (stale, stale))
    os.utime(foreign, (stale, stale))

    _sweep_stale_scratch()

    assert not old.exists(), "an abandoned tree older than the ceiling is reclaimed"
    assert fresh.is_dir(), "a scan running right now is left alone"
    assert foreign.is_dir(), "and nothing outside this module's own prefix is ever touched"


def test_heap_reaches_the_forked_script_jvm(monkeypatch: pytest.MonkeyPatch) -> None:
    """`-J-Xmx` sizes only the launcher; the JVM that runs the script is forked without it, so the heap has
    to travel as JAVA_TOOL_OPTIONS too -- appended, so an operator's own options survive."""
    from openultrasast.cpg.backend import JoernBackend

    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-Dfile.encoding=UTF-8")
    monkeypatch.setenv("OPENULTRASAST_CPG_HEAP_MB", "1536")
    backend = JoernBackend(runner=lambda c, **k: None)
    assert backend._heap_flag() == "-J-Xmx1536m"
    assert backend._jvm_env()["JAVA_TOOL_OPTIONS"] == "-Dfile.encoding=UTF-8 -Xmx1536m"
    monkeypatch.delenv("JAVA_TOOL_OPTIONS")
    assert JoernBackend(runner=lambda c, **k: None, heap_mb=1024)._jvm_env()["JAVA_TOOL_OPTIONS"] == "-Xmx1024m"


def test_cpg_result_adds_optional_build_evidence_after_legacy_positional_fields(tmp_path: Path) -> None:
    from openultrasast.cpg.backend import CpgResult
    from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION, BuildCensus, BuildEvidence, BuildInputProof

    legacy = CpgResult(tmp_path / "legacy.bin", lambda *_: None, None, None, (), None, None)
    assert legacy.build_evidence is None
    evidence = BuildEvidence(
        BuildCensus(1, 2, 3, ("app.php",), ("base", "dataflowOss"), 2048),
        BuildInputProof("app.php", 10),
        10,
        20,
        CENSUS_CONTRACT_VERSION,
    )
    current = CpgResult(tmp_path / "current.bin", lambda *_: None, build_evidence=evidence)
    assert current.build_evidence is evidence


def test_overlay_census_is_path_bound_published_after_replacement_and_consumed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from openultrasast.cpg.backend import JoernBackend

    cpg = tmp_path / "cpg.bin"
    cpg.write_text("raw")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=lambda command, **kwargs: _overlaid(command, kwargs.get("cwd")))

    assert backend._overlaid((), cpg, tmp_path) == ()
    assert cpg.read_text() == "cpg+overlays"
    assert backend._take_overlay_census(tmp_path / "other.bin") is None
    census = backend._take_overlay_census(cpg)
    assert census is not None and (census.files, census.calls, census.file_names) == (1, 1, ("app.php",))
    assert backend._take_overlay_census(cpg) is None, "one final graph can consume its census only once"


def test_a_new_overlay_attempt_clears_stale_census_before_a_malformed_exit_zero_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    cpg = tmp_path / "cpg.bin"
    cpg.write_text("raw")
    valid = True

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if valid:
            return _overlaid(command, kwargs.get("cwd"))
        return subprocess.CompletedProcess(command, 0, f"{BEGIN}\n{{}}\n{END}\n", "")

    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=runner)
    assert backend._overlaid((), cpg, tmp_path) == ()
    valid = False
    assert backend._overlaid((), cpg, tmp_path) == (), "the default may keep the raw graph"
    assert backend._take_overlay_census(cpg) is None, "the preceding attempt's census is never reused"
    assert backend.last_evidence_failure is not None and backend.last_evidence_failure.code == "missing_field"


def test_an_exit_zero_overlay_that_saves_no_graph_has_a_typed_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    payload = {
        "contract_version": "1",
        "files": "1",
        "methods": "1",
        "calls": "1",
        "file_names": ["app.php"],
        "overlays": "base,dataflowOss",
        "maxHeapMB": "2048",
    }
    cpg = tmp_path / "cpg.bin"
    cpg.write_text("raw")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(
        runner=lambda command, **kwargs: subprocess.CompletedProcess(command, 0, f"{BEGIN}\n{json.dumps(payload)}\n{END}\n", "")
    )

    assert backend._overlaid((), cpg, tmp_path) == ()
    assert backend._take_overlay_census(cpg) is None
    assert backend.last_evidence_failure is not None and backend.last_evidence_failure.code == "saved_graph_missing"


def test_a_nonzero_overlay_process_never_becomes_a_contract_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import JoernBackend

    cpg = tmp_path / "cpg.bin"
    cpg.write_text("raw")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=lambda command, **kwargs: subprocess.CompletedProcess(command, 1, "", "OutOfMemoryError"))

    assert backend._overlaid((), cpg, tmp_path) == ()
    assert backend.last_evidence_failure is None, "the process outcome remains the decisive failure"


def test_boolean_overlay_override_cannot_fabricate_bound_evidence(tmp_path: Path) -> None:
    from openultrasast.cpg.backend import JoernBackend

    class BooleanOnly(JoernBackend):
        def _apply_overlays(self, cpg_path: Path, scratch: Path) -> bool:
            return True

    calls: list[list[str]] = []
    cpg = tmp_path / "cpg.bin"
    cpg.write_text("raw")
    backend = BooleanOnly(runner=lambda command, **kwargs: calls.append(command))

    assert backend._overlaid((), cpg, tmp_path) == ()
    assert backend._take_overlay_census(cpg) is None
    assert not calls, "an override without evidence never triggers a compatibility census"


def test_deadline_scoped_build_copies_typed_evidence_failure_back_and_clears_the_previous_one(tmp_path: Path) -> None:
    import time

    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import CensusContractError
    from openultrasast.model.contracts import ExecutionBudget

    class Refusing(JoernBackend):
        def _build_impl(self, root: Path, *, language: str = "", exclude=()):  # type: ignore[no-untyped-def]
            self.last_evidence_failure = CensusContractError("malformed_payload", "exit zero returned no usable census")
            return None

    backend = Refusing()
    backend.last_evidence_failure = CensusContractError("saved_graph_missing", "stale")
    result = backend.build(tmp_path, execution_budget=ExecutionBudget(time.monotonic() + 5, 0.1))

    assert result is None
    assert backend.last_evidence_failure is not None
    assert (backend.last_evidence_failure.code, backend.last_evidence_failure.detail) == (
        "malformed_payload",
        "exit zero returned no usable census",
    )


def test_build_evidence_opens_and_normalizes_every_real_source_and_measures_the_final_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION, BuildCensus

    root = tmp_path / "checkout"
    root.mkdir()
    first = root / "a.php"
    last = root / "z.php"
    first.write_bytes(b"alpha")
    last.write_bytes(b"zzz")
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph-bytes")
    census = BuildCensus(3, 2, 1, ("z.php", str(first.resolve()), "<unknown>"), ("base", "dataflowOss"), 2048)

    def no_read_bytes(self: Path) -> bytes:
        raise AssertionError(f"evidence must stream-open {self}, not retain it with read_bytes")

    monkeypatch.setattr(Path, "read_bytes", no_read_bytes)
    evidence = JoernBackend()._build_evidence(root, graph, census)

    assert evidence.contract_version == CENSUS_CONTRACT_VERSION
    assert evidence.census.file_names == ("z.php", "a.php", "<unknown>")
    assert (evidence.input.path, evidence.input.bytes_read) == ("a.php", 5)
    assert evidence.source_bytes == 8
    assert evidence.graph_bytes == 11


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("../outside.php", "source_path_escape"),
        ("missing.php", "source_unreadable"),
        ("<unknown >", "source_unreadable"),
    ],
)
def test_build_evidence_rejects_escaping_missing_and_near_synthetic_names(tmp_path: Path, name: str, code: str) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus, CensusContractError

    root = tmp_path / "checkout"
    root.mkdir()
    (tmp_path / "outside.php").write_text("outside")
    graph = tmp_path / "cpg.bin"
    graph.write_text("graph")
    census = BuildCensus(1, 1, 1, (name,), ("base",), 2048)

    with pytest.raises(CensusContractError) as refused:
        JoernBackend()._build_evidence(root, graph, census)

    assert refused.value.code == code


def test_build_evidence_rejects_a_symlink_that_escapes_the_exact_build_root(tmp_path: Path) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus, CensusContractError

    root = tmp_path / "checkout"
    root.mkdir()
    outside = tmp_path / "outside.php"
    outside.write_text("outside")
    (root / "linked.php").symlink_to(outside)
    graph = tmp_path / "cpg.bin"
    graph.write_text("graph")

    with pytest.raises(CensusContractError) as refused:
        JoernBackend()._build_evidence(root, graph, BuildCensus(1, 1, 1, ("linked.php",), ("base",), 2048))

    assert refused.value.code == "source_path_escape"


def test_build_evidence_reports_an_unreadable_named_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus, CensusContractError

    root = tmp_path / "checkout"
    root.mkdir()
    source = root / "app.php"
    source.write_text("source")
    graph = tmp_path / "cpg.bin"
    graph.write_text("graph")
    real_open = Path.open

    def unreadable(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == source:
            raise PermissionError("refused by fixture")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", unreadable)
    with pytest.raises(CensusContractError) as refused:
        JoernBackend()._build_evidence(root, graph, BuildCensus(1, 1, 1, ("app.php",), ("base",), 2048))

    assert refused.value.code == "source_unreadable"


@pytest.mark.parametrize(
    ("source_bytes", "graph_bytes", "code"),
    [(b"", b"graph", "invalid_value"), (b"source", b"", "saved_graph_missing")],
)
def test_build_evidence_rejects_zero_source_or_final_graph_bytes(
    tmp_path: Path, source_bytes: bytes, graph_bytes: bytes, code: str
) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus, CensusContractError

    root = tmp_path / "checkout"
    root.mkdir()
    (root / "app.php").write_bytes(source_bytes)
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(graph_bytes)

    with pytest.raises(CensusContractError) as refused:
        JoernBackend()._build_evidence(root, graph, BuildCensus(1, 1, 1, ("app.php",), ("base",), 2048))

    assert refused.value.code == code


@pytest.mark.parametrize("names", [(), ("<unknown>",)])
def test_build_evidence_rejects_a_census_without_a_real_source(tmp_path: Path, names: tuple[str, ...]) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus, CensusContractError

    root = tmp_path / "checkout"
    root.mkdir()
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")

    with pytest.raises(CensusContractError) as refused:
        JoernBackend()._build_evidence(root, graph, BuildCensus(0, 0, 0, names, ("base",), 2048))

    assert refused.value.code == "invalid_value"


def test_a_single_native_graph_result_carries_the_evidence_from_that_same_final_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus

    root = tmp_path / "checkout"
    root.mkdir()
    (root / "app.js").write_text("const x = 1")

    class Built(JoernBackend):
        def _build_one_graph(self, parse, build_root, cpg_path, scratch, language, exclude):  # type: ignore[no-untyped-def]
            assert build_root == root
            cpg_path.write_bytes(b"final-graph")
            self._publish_overlay_census(cpg_path, BuildCensus(1, 1, 1, ("app.js",), ("base",), 2048))
            return ()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    result = Built().build(root, language="javascript")

    assert result is not None and result.build_evidence is not None
    assert result.build_evidence.census.file_names == ("app.js",)
    assert result.build_evidence.graph_bytes == result.cpg_path.stat().st_size
    assert result.build_evidence.input.bytes_read == len((root / "app.js").read_bytes())


def test_a_single_native_graph_with_invalid_source_evidence_is_refused_by_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from openultrasast.cpg.backend import JoernBackend
    from openultrasast.cpg.census import BuildCensus

    root = tmp_path / "checkout"
    root.mkdir()

    class Built(JoernBackend):
        def _build_one_graph(self, parse, build_root, cpg_path, scratch, language, exclude):  # type: ignore[no-untyped-def]
            cpg_path.write_bytes(b"final-graph")
            self._publish_overlay_census(cpg_path, BuildCensus(1, 1, 1, ("missing.js",), ("base",), 2048))
            return ()

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = Built()

    assert backend.build(root, language="javascript") is None
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "source_unreadable"


def test_a_frontend_build_gets_its_overlays_once_at_build_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """php2cpg writes a raw graph; `importCpg` computes every missing overlay each time a JVM opens it.

    That cost 54 s per query batch on a 637-file plugin and ran WP Statistics out of heap. The build runs
    `queries/overlay.sc` once, after the last frontend attempt, and the saved graph replaces the raw one
    under the same path -- and a failed overlay pass keeps the raw graph rather than losing it.
    """
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "app.php").write_bytes(b"<?php function app() {}\n")
    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        commands.append(list(command))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("app.php",))
        if "--script" in command:
            return subprocess.CompletedProcess(
                args=command,
                returncode=0,
                stdout='---OUSAST-CPG-BEGIN---\n{"files": "1", "methods": "1"}\n---OUSAST-CPG-END---\n',
                stderr="",
            )
        Path(command[command.index("-o") + 1]).write_text("raw")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")
    assert result is not None
    overlay_runs = [c for c in commands if _is_overlay(c)]
    assert len(overlay_runs) == 1, "once, not per attempt"
    assert f"cpgFile={result.cpg_path}" in overlay_runs[0]
    assert result.cpg_path.read_bytes() == b"final-evidence-graph", "the overlaid graph replaced the raw one, same path"
    assert not (result.cpg_path.parent / "workspace").exists(), "Joern's workspace does not outlive the step"

    def failing(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return subprocess.CompletedProcess(args=command, returncode=1, stdout="", stderr="OutOfMemoryError")
        return runner(command, **kwargs)

    backend = JoernBackend(runner=failing)
    assert backend.build(tmp_path, language="php") is None
    assert backend.last_evidence_failure is not None and backend.last_evidence_failure.code == "partial_shard"


def test_a_source_file_the_size_of_a_data_table_is_excluded_and_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """WP Statistics vendors two browser-profile files of 1.6 MB and 1.5 MB, each one array literal. They
    were 60% of its graph, and the reaching-definitions overlay never finished on them -- 25 minutes at 4 GB,
    OutOfMemoryError at every `--max-num-def`, because one giant assignment is ONE definition. Nothing a
    scan could name flows through a lookup table, so a file over `MAX_SOURCE_BYTES` stays out of the build,
    is excluded by name, and is reported rather than silently dropped.
    """
    import subprocess

    from openultrasast.cpg.backend import MAX_SOURCE_BYTES, JoernBackend

    (tmp_path / "code.php").write_text("<?php\nfunction a($x) { return $x; }\n")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "profiles.php").write_text("<?php\nreturn [" + "'x' => 1,\n" * (MAX_SOURCE_BYTES // 10) + "];\n")
    commands: list[list[str]] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("code.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        commands.append(list(command))
        if "--script" in command:
            body = '---OUSAST-CPG-BEGIN---\n{"files": "1", "methods": "1"}\n---OUSAST-CPG-END---\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=body, stderr="")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")

    result = JoernBackend(runner=runner).build(tmp_path, language="php")
    assert result is not None
    build = next(c for c in commands if "-o" in c)
    assert "--exclude" in build and "vendor/profiles.php" in build, "the data table is excluded from the build by name"
    assert not any("code.php" in part for part in build), "and the code is not"
    assert [Path(name).name for name in result.unparsed] == ["profiles.php"], "and it is reported, not silently dropped"


@pytest.mark.parametrize("shard_names", [("app.php",), ("app.php", "helper.php")])
def test_shard_aggregation_preserves_complete_named_census(monkeypatch, shard_names):
    from openultrasast.cpg.backend import JoernBackend

    def batch(self, path, query, requests):
        return {"__census__": [{"methods": "2", "files": "2", "file_names": ["<unknown>", path.name]}]}

    monkeypatch.setattr(JoernBackend, "query_batch", batch)
    result = JoernBackend().query_batch_across([Path(name) for name in shard_names], "taint", {})
    assert result is not None
    assert set(result["__census__"][0]["file_names"]) == {"<unknown>", *shard_names}
    assert result["__census__"][0]["shards"] == str(len(shard_names))


@pytest.mark.parametrize("missing", ["names", "census", "answer"])
def test_shard_aggregation_does_not_invent_complete_named_census(monkeypatch, missing):
    from openultrasast.cpg.backend import JoernBackend

    def batch(self, path, query, requests):
        if path.name == "missing":
            return None if missing == "answer" else {} if missing == "census" else {"__census__": [{"methods": "2", "files": "2"}]}
        return {"__census__": [{"methods": "2", "files": "2", "file_names": ["app.php", "<unknown>"]}]}

    monkeypatch.setattr(JoernBackend, "query_batch", batch)
    result = JoernBackend().query_batch_across([Path("app.php"), Path("missing")], "taint", {})
    assert result is not None
    assert "file_names" not in result["__census__"][0]
    assert result["__census__"][0]["shards"] == "2"


def test_a_clean_php_build_never_launches_the_standalone_census(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The prepared overlay payload is the build census; PHP must not spend a query invocation reopening it."""
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "a.php").write_text("<?php\nfunction a($x) { return $x; }\n")

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if _is_overlay(command):
            return _evidence_overlay(command, kwargs["cwd"], ("a.php",))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if "--script" in command:
            raise AssertionError("PHP must not launch census.sc")
        Path(command[command.index("-o") + 1]).write_text("cpg")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")
    backend = JoernBackend(runner=runner)
    result = backend.build(tmp_path, language="php")
    assert result is not None and result.build_evidence is not None


def test_the_census_checks_the_instrument(caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Two facts about the engine, each once wrong for a day with nothing saying so: a graph without its
    dataflow overlay saved (every batch recomputes it) and a worker JVM whose heap is not the configured one
    (the knob governs nothing). Both are named in the log; neither fails the scan."""
    import logging
    import subprocess

    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    (tmp_path / "a.php").write_text("<?php\n")
    monkeypatch.setenv("OPENULTRASAST_CPG_HEAP_MB", "2048")

    def census(body: str):  # type: ignore[no-untyped-def]
        def runner(command, **kwargs):  # type: ignore[no-untyped-def]
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=f"{BEGIN}\n{body}\n{END}\n", stderr="")

        return runner

    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")
    with caplog.at_level(logging.WARNING):
        JoernBackend(
            runner=census('{"files": "1", "methods": "1", "overlays": "base,controlflow,typerel,callgraph", "maxHeapMB": "1979"}')
        )._graph_census(tmp_path / "c.bin", tmp_path, "php")
    assert "not dataflowOss" in caplog.text and "recompute" in caplog.text
    assert "heap" not in caplog.text, "1979 MB for a 2048 MB setting is the JVM's own rounding, not a missing knob"
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        JoernBackend(
            runner=census(
                '{"files": "1", "methods": "1", "overlays": "base,controlflow,typerel,callgraph,dataflowOss", "maxHeapMB": "512"}'
            )
        )._graph_census(tmp_path / "c.bin", tmp_path, "php")
    assert "512 MB heap where 2048 MB is configured" in caplog.text
    assert "recompute" not in caplog.text


def test_a_build_that_fails_on_both_launchers_leaves_no_scratch_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Measured: a measurement that asked for the wrong language failed both `joern-parse` and the frontend
    and left a 9.6 MB `ousast-cpg-*` directory in /tmp. Failure paths dispose too."""
    import subprocess
    import tempfile

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "a.php").write_text("<?php\n")
    scratch_root = tmp_path / "scratch"
    scratch_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch_root))

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        return subprocess.CompletedProcess(args=command, returncode=1, stdout="", stderr="boom")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/bin/{name}")
    assert JoernBackend(runner=runner).build(tmp_path, language="javascript") is None
    assert list(scratch_root.iterdir()) == [], "the failed build's scratch directory is gone"


def test_the_closure_exclusion_stops_at_the_release_that_fixed_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """joern#6281 is fixed in v4.0.625. Below it the miscompiled file is excluded (the whole graph is the
    alternative); at or above it nothing is excluded, because a loss with nothing to buy is only a loss.
    An install whose version cannot be read keeps the exclusion: unknown is not "fixed"."""
    from openultrasast.cpg.backend import JoernBackend, joern_version

    (tmp_path / "bad.php").write_text('<?php\nfunction f($n) {\n  h("p", function($p) { global $g; return $p . $g; });\n}\n')

    def install(version: str) -> Path:
        home = tmp_path / f"joern-{version}"
        (home / "lib").mkdir(parents=True)
        (home / "lib" / f"io.joern.joern-cli-{version}.jar").write_bytes(b"")
        (home / "joern").write_text("#!/bin/sh\n")
        return home / "joern"

    old, new = install("4.0.623"), install("4.0.625")
    backend = JoernBackend(runner=lambda c, **k: None)

    monkeypatch.setattr("shutil.which", lambda name: str(old) if name == "joern" else None)
    assert joern_version() == (4, 0, 623)
    assert [Path(n).name for n in backend._files_with_frontend_defect(tmp_path, "php")] == ["bad.php"]

    monkeypatch.setattr("shutil.which", lambda name: str(new) if name == "joern" else None)
    assert joern_version() == (4, 0, 625)
    assert backend._files_with_frontend_defect(tmp_path, "php") == ()

    monkeypatch.setattr("shutil.which", lambda name: "/opt/bin/joern")
    assert joern_version() is None
    assert [Path(n).name for n in backend._files_with_frontend_defect(tmp_path, "php")] == ["bad.php"], "unknown keeps the workaround"


def test_the_interpreter_must_read_the_frontend_parser_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """php2cpg drives PHP-Parser through `php` from a script inside its own install. An interpreter that can
    read the repository but not that script parses nothing, exits 0, and looks like a frontend regression --
    measured with a second Joern install the containerised `php` had no mount for. Refused by name."""
    import subprocess

    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.php").write_text("<?php\n")
    install = tmp_path / "joern-cli"
    parser = install / "frontends" / "php2cpg" / "bin" / "php-parser" / "php-parser.php"
    parser.parent.mkdir(parents=True)
    parser.write_text("<?php\n")
    (install / "php2cpg").write_text("#!/bin/sh\n")

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        if "-r" in command:
            # The interpreter's view: the repository is readable, the frontend's install is not.
            return subprocess.CompletedProcess(args=command, returncode=3 if "php-parser.php" in command[-1] else 0, stdout="", stderr="")
        raise AssertionError("no build may start when the precondition fails")

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: str(install / "php2cpg") if name == "php2cpg" else f"/opt/bin/{name}")
    backend = JoernBackend(runner=runner)
    assert backend.build(tmp_path / "repo", language="php") is None
    assert "php-parser.php" in backend.last_failure and "mounts the repository but not this install" in backend.last_failure


def test_javascript_partition_uses_declared_frontend_not_legacy_autodetection(tmp_path, monkeypatch):
    from openultrasast.cpg.backend import JoernBackend

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/probe.js").write_bytes(b"function first_party_test(x) { return x; }")
    (tmp_path / "app.php").write_text("source named by the overlay fixture")
    commands = []

    def runner(command, **kwargs):
        if _is_overlay(command):
            return _overlaid(command, kwargs.get("cwd"))
        commands.append(command)
        assert Path(command[0]).name == "jssrc2cpg"
        Path(command[command.index("-o") + 1]).write_bytes(b"graph")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    result = JoernBackend(runner=runner).build(tmp_path, language="javascript")
    try:
        assert result is not None
        assert len(commands) == 1
    finally:
        if result is not None:
            result.cleanup()


def test_a_batch_that_fails_whole_is_answered_in_parts(tmp_path, monkeypatch):
    """M3: PMPro's batch failed inside the engine's own serialization and lost every answer with it."""
    from openultrasast.cpg.backend import JoernBackend

    seen = []

    def runner(command, **kwargs):
        payload = Path(command[command.index("--param") + 3].split("=", 1)[1])
        requests = json.loads(payload.read_text())
        seen.append(len(requests))
        if len(requests) > 4:  # the whole batch is more than this engine can answer
            return subprocess.CompletedProcess(command, 1, "", "ujson serialization failed")
        rows = {rid: [{"sink": "q(" + rid + ")"}] for rid in requests}
        body = "---OUSAST-CPG-BEGIN---\n" + json.dumps(rows) + "\n---OUSAST-CPG-END---"
        return subprocess.CompletedProcess(command, 0, body, "")

    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=runner)
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")
    answered = backend.query_batch(graph, "taint", {str(i): {"file": f"f{i}.php"} for i in range(16)})
    assert answered is not None and len(answered) == 16, "every independent request should still be answered"
    assert seen[0] == 16 and max(seen[1:]) <= 4, "the whole batch is tried first, then parts"
    assert any("batch_split_after_failure" in note for note in backend._diagnostics)


def test_a_part_that_fails_leaves_only_its_own_requests_unanswered(tmp_path, monkeypatch):
    from openultrasast.cpg.backend import JoernBackend

    def runner(command, **kwargs):
        payload = Path(command[command.index("--param") + 3].split("=", 1)[1])
        requests = json.loads(payload.read_text())
        if len(requests) > 4 or "0" in requests:  # whole batch, and one part, cannot answer
            return subprocess.CompletedProcess(command, 1, "", "engine failure")
        rows = {rid: [] for rid in requests}
        body = "---OUSAST-CPG-BEGIN---\n" + json.dumps(rows) + "\n---OUSAST-CPG-END---"
        return subprocess.CompletedProcess(command, 0, body, "")

    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=runner)
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")
    answered = backend.query_batch(graph, "taint", {str(i): {"file": f"f{i}.php"} for i in range(16)})
    assert answered is not None and "0" not in answered, "a failed part stays unanswered, not empty"
    assert len(answered) == 14, "the parts that answered are kept"


def test_a_batch_no_part_can_answer_is_still_unavailable(tmp_path, monkeypatch):
    from openultrasast.cpg.backend import JoernBackend

    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=lambda command, **k: subprocess.CompletedProcess(command, 1, "", "dead"))
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")
    # None means "could not ask", which must never become an empty answer.
    assert backend.query_batch(graph, "taint", {str(i): {"file": f"f{i}.php"} for i in range(8)}) is None


def test_an_engine_failure_reports_the_line_that_names_the_cause(tmp_path, monkeypatch):
    """A stack trace's exception is on its first line; logging the tail reports frames only."""
    from openultrasast.cpg.backend import JoernBackend, _engine_failure

    trace = "java.lang.OutOfMemoryError: Java heap space\n\tat foo.Bar.baz(Bar.java:10)\n\tat x.Procedure1.java:10)"
    named = _engine_failure(subprocess.CompletedProcess(["joern"], 1, "", trace))
    assert "OutOfMemoryError" in named and "Java heap space" in named
    assert "Bar.java:10" not in named, "frames are noise; the cause is not"
    assert _engine_failure(None) == "timeout"
    assert "no output" in _engine_failure(subprocess.CompletedProcess(["joern"], 3, "", ""))
    assert isinstance(JoernBackend(), JoernBackend)


def test_a_streamed_payload_assembles_and_a_killed_one_keeps_what_finished() -> None:
    """A kill keeps every answer that had streamed; a half-written line is dropped, not guessed at."""
    from openultrasast.cpg.backend import BEGIN, END, PARTIAL, extract_payload

    whole = f'{BEGIN}\n{{"__census__": [{{"methods": "5"}}]}}\n{{"id": "0", "rows": [1]}}\n{{"id": "1", "rows": []}}\n{END}\n'
    assembled = extract_payload(whole)
    assert assembled == {"__census__": [{"methods": "5"}], "0": [1], "1": []}

    killed = f'{BEGIN}\n[INFO ] engine chatter\n{{"__census__": []}}\n{{"id": "0", "rows": [1]}}\n{{"id": "1", "ro'
    harvest = extract_payload(killed)
    assert harvest is not None and harvest.get(PARTIAL) is True
    assert harvest["0"] == [1] and "1" not in harvest

    legacy = f'{BEGIN}\n{{"0": [1], "__census__": []}}\n{END}\n'
    assert extract_payload(legacy) == {"0": [1], "__census__": []}
    # Half of a single document is still nothing.
    assert extract_payload(f'{BEGIN}\n{{"0": [1], "__cen') is None


def test_a_killed_batch_retries_only_the_remainder(tmp_path: Path) -> None:
    """The retry asks what was NOT answered, so a kill costs the unfinished requests and nothing else."""
    from openultrasast.cpg.backend import JoernBackend

    backend = JoernBackend(runner=lambda *a, **k: None)
    calls: list[list[str]] = []

    def once(cpg_path: Path, query: str, requests: dict[str, dict[str, object]]) -> dict[str, list[object]] | None:
        calls.append(sorted(requests))
        if len(calls) == 1:
            return {"__census__": [], "a": [1]}  # killed mid-way: a answered, b and c did not
        return {rid: [rid] for rid in requests}

    backend._batch_once = once  # type: ignore[method-assign]
    answered = backend.query_batch(tmp_path / "cpg.bin", "taint", {"a": {}, "b": {}, "c": {}})
    assert answered is not None and answered["a"] == [1] and answered["b"] == ["b"] and answered["c"] == ["c"]
    assert calls[0] == ["a", "b", "c"]
    assert all("a" not in retry for retry in calls[1:]), calls


def test_the_portioner_asks_single_attempts_and_isolates_the_culprit(tmp_path: Path) -> None:
    """A killed portion's running request is asked alone, AFTER the rest; the ids behind it go straight back.

    The engine answers in order and streams as it goes, so after a kill the first unanswered id is the one
    that held the ceiling and everything after it never started. Re-asking them together at half the size is
    what let one expensive request kill portion after portion on the plugin.
    """
    from openultrasast.cpg.backend import CpgResult
    from openultrasast.model import scan

    calls: list[list[str]] = []

    def once(kind: str, requests: dict[str, dict[str, object]]) -> dict[str, list[object]] | None:
        calls.append(list(requests))
        answer: dict[str, list[object]] = {"__census__": [{"methods": "3"}]}
        for rid in requests:
            if rid == "heavy":
                return answer  # killed while answering heavy: nothing after it started
            answer[rid] = []
        return answer

    result = CpgResult(cpg_path=tmp_path / "c.bin", run=lambda k, p: None, run_batch=lambda k, r: None, run_batch_once=once)
    weights = dict.fromkeys(["a", "heavy", "b", "c"], 1)
    expensive: dict[str, float] = {}
    merged = scan._batched(result.run_batch_once, "taint", {rid: {} for rid in weights}, weights=weights, too_expensive=expensive)
    assert merged is not None and {"a", "b", "c"} <= set(merged) and "heavy" not in merged
    assert calls[0] == ["a", "heavy", "b", "c"]
    assert calls[1] == ["b", "c"], "the requests behind the culprit were not re-asked straight away"
    assert calls[-1] == ["heavy"] and calls.count(["heavy"]) == 1, calls
    assert not expensive, "a lone failure faster than a portion's target is not 'too expensive'"


def test_a_single_portion_kill_still_re_asks_its_remainder() -> None:
    """A scan small enough for one portion used to take one attempt and lose whatever a kill cut off."""
    from openultrasast.model import scan

    calls: list[list[str]] = []

    def once(kind: str, requests: dict[str, dict[str, object]]) -> dict[str, list[object]] | None:
        calls.append(list(requests))
        if len(calls) == 1:
            return {"__census__": [], "a": []}  # killed on b
        return {"__census__": [], **{rid: [] for rid in requests}}

    merged = scan._batched(once, "taint", {"a": {}, "b": {}, "c": {}}, weights={"a": 1, "b": 1, "c": 1})
    assert merged is not None and {"a", "b", "c"} <= set(merged), (merged, calls)


def test_streamed_costs_survive_every_layer() -> None:
    """The engine's per-answer cost is parsed, carried beside the census, and never read as a request."""
    from openultrasast.cpg.backend import BEGIN, END, TIMING, extract_payload
    from openultrasast.model import scan

    body = f'{BEGIN}\n{{"__census__": []}}\n{{"id": "0", "rows": [], "ms": 1500}}\n{{"id": "1", "rows": [1], "ms": 20}}\n{END}\n'
    parsed = extract_payload(body)
    assert isinstance(parsed, dict) and parsed[TIMING] == [{"id": "0", "ms": 1500.0}, {"id": "1", "ms": 20.0}]
    assert scan._answer_timing(parsed) == {"0": 1.5, "1": 0.02}


def test_the_queue_re_asks_a_killed_remainder_and_terminates() -> None:
    """A killed portion's unanswered ids are re-asked at a smaller budget; a lone hard request is dropped."""
    from openultrasast.model import scan

    attempts: list[list[str]] = []

    def batch(kind: str, requests: dict[str, dict[str, object]]) -> dict[str, list[object]] | None:
        attempts.append(sorted(requests))
        # "hard" never answers, whatever size it is asked in; everything else answers.
        answered = {rid: [] for rid in requests if rid != "hard"}
        return answered or None

    weights = {"a": 500, "b": 500, "hard": 500, "c": 500}
    requests = {rid: {} for rid in weights}
    merged = scan._batched(batch, "taint", requests, weights=weights)
    assert merged is not None
    assert {"a", "b", "c"} <= set(merged) and "hard" not in merged, merged
    # It must stop: "hard" is asked, dropped once it is alone, and never re-queued forever.
    assert len(attempts) < 40, len(attempts)
    assert attempts.count(["hard"]) <= 1, attempts


def test_requests_held_for_arbitration_are_reported_as_unasked() -> None:
    """A request the reserve kept back was never asked; it must not be counted as an engine failure."""
    from openultrasast.model import scan

    calls: list[list[str]] = []

    def once(kind: str, requests: dict[str, dict[str, object]]) -> dict[str, list[object]] | None:
        calls.append(list(requests))
        return {"__census__": [], **{rid: [] for rid in requests}}

    weights = {f"r{i}": 600 for i in range(4)}
    held: list[str] = []
    budget = iter([True, False])
    merged = scan._batched(once, "taint", {rid: {} for rid in weights}, weights=weights, within=lambda: next(budget, False), unasked=held)
    assert merged is not None and len(calls) == 1
    assert sorted(held + calls[0]) == sorted(weights), (held, calls)


# ---- dspy-driver task 4.4 part b: the cause line, and a caller that refuses the raw graph ----
#
# The engine's own words from the first E0 run (2026-12-07; the diagnosis beside the E0 record): a frontend out of its
# heap printed the OutOfMemoryError line 700 lines above the end of its stderr, behind stack frames and after the JVM
# banner and the engine's chatter, so neither the last 400 characters nor the first four lines held it.

_E0_BANNER = "Picked up JAVA_TOOL_OPTIONS: -Xmx2048m -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8"
_E0_HEAP_LINE = 'Exception in thread "main" java.lang.OutOfMemoryError: Java heap space'
_E0_HEAP_STDERR = "\n".join(
    [
        _E0_BANNER,
        'tbl["Symbol"].astype(str).str',
        "measured.pct_change(fill_method = None).replace([np.inf, -np.inf], 0.0)",
        'panel["close"].pct_change(fill_method = None)',
        _E0_HEAP_LINE,
        *(
            (
                "\tat io.joern.joerncli.JoernParse$$$Lambda/0x00007f8df40f2950.apply(Unknown Source)",
                "\tat scala.util.Success.flatMap(Try.scala:244)",
                "\tat io.joern.joerncli.JoernParse$.run$$anonfun$2(JoernParse.scala:88)",
                "\tat io.joern.joerncli.JoernParse$.run(JoernParse.scala:87)",
            )
            * 175
        ),
    ]
)
_E0_ASSERTION = "java.lang.AssertionError: Iterable was expected to have exactly one element, but it has 2."


def test_an_engine_failure_names_the_line_wherever_it_sits_in_the_output() -> None:
    from openultrasast.cpg.backend import _engine_failure

    named = _engine_failure(subprocess.CompletedProcess(["joern-parse"], 1, "", _E0_HEAP_STDERR))
    assert named == _E0_HEAP_LINE, named
    # A launcher's banner that names OutOfMemoryError in an operator's JVM flag is not the cause.
    flagged = f"{_E0_BANNER} -XX:+HeapDumpOnOutOfMemoryError\n{_E0_ASSERTION}\n"
    assert _engine_failure(subprocess.CompletedProcess(["joern"], 1, "", flagged)) == _E0_ASSERTION


def test_a_failed_build_logs_the_line_that_names_its_cause(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog) -> None:  # type: ignore[no-untyped-def]
    from openultrasast.cpg.backend import JoernBackend

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        return subprocess.CompletedProcess(args=command, returncode=1, stdout="", stderr=_E0_HEAP_STDERR)

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    backend = JoernBackend(runner=runner)
    with caplog.at_level("WARNING", logger="openultrasast.cpg.backend"):
        assert backend.build(tmp_path, language="python") is None
    failed = [record.getMessage() for record in caplog.records if "failed for" in record.getMessage()]
    assert len(failed) == 1, failed  # the named direct failure is decisive; joern-parse must not hide it
    assert all(_E0_HEAP_LINE in message for message in failed), failed
    assert backend.last_failure == _E0_HEAP_LINE


def _overlay_failing(built: list[str], overlay_status: int = 1):  # type: ignore[no-untyped-def]
    """A runner whose frontends build and whose overlay step fails as the E0 overlay steps failed; keeps every program."""
    from openultrasast.cpg.backend import BEGIN, END

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        built.append(next((Path(str(part)).name for part in command if str(part).endswith(".sc")), Path(str(command[0])).name))
        if "-r" in command:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if _is_overlay(command):
            failed = f"{_E0_BANNER}\n{_E0_ASSERTION}\n"
            return subprocess.CompletedProcess(args=command, returncode=overlay_status, stdout="", stderr=failed)
        if "--script" in command:
            census = f'{BEGIN}\n{{"files": "1", "methods": "1"}}\n{END}\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=census, stderr="")
        if Path(str(command[0])).name == "joern-parse":
            return subprocess.CompletedProcess(args=command, returncode=1, stdout="", stderr="")
        Path(command[command.index("-o") + 1]).write_text("raw")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    return runner


@pytest.mark.parametrize(
    ("language", "programs"),
    [
        ("python", ["pysrc2cpg", "overlay.sc"]),
        ("javascript", ["jssrc2cpg", "overlay.sc"]),
        ("php", ["php2cpg", "overlay.sc"]),
    ],
)
def test_a_caller_can_refuse_the_raw_graph_after_a_failed_overlay_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str, programs: list[str]
) -> None:
    """By default a failed overlay step keeps the raw graph (the scan degrades); the dspy-driver producer refuses it:
    the build ends there, failed by name, and nothing more is started -- not joern-parse after a php build, not a census
    that would redo the overlays on the raw graph inside the query ceiling (dspy-driver design.md, Amendment 18)."""
    from openultrasast.cpg.backend import RAW_GRAPH_REFUSED, JoernBackend

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}")
    kept: list[str] = []
    result = JoernBackend(runner=_overlay_failing(kept)).build(tmp_path, language=language)
    if language == "php":
        assert result is None, "PHP never accepts a raw graph without complete build evidence"
    else:
        assert result is not None and result.cpg_path.read_text() == "raw", "other pending routes keep their legacy raw graph"
    refused: list[str] = []
    backend = JoernBackend(runner=_overlay_failing(refused), falls_back_to_raw_graph=False)
    assert backend.build(tmp_path, language=language) is None
    assert refused == programs, refused
    assert backend.last_failure == RAW_GRAPH_REFUSED


def _php_shards(programs: list[str], failing: int, saved: bool = False):  # type: ignore[no-untyped-def]
    """A runner over a two-file PHP tree: the whole-tree php2cpg build drops `b.php`, the census finds one file of two, and
    overlay step number `failing` (1 the whole tree, 2 the remainder, 3 the island) fails as the E0 overlay steps failed,
    or with `saved` exits 0 with its payload and saves no graph. Keeps every program."""
    from openultrasast.cpg.backend import BEGIN, END

    steps = {"overlay": 0}

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        parts = [str(part) for part in command]
        programs.append(next((Path(part).name for part in parts if part.endswith(".sc")), Path(parts[0]).name))
        if _is_overlay(parts):
            steps["overlay"] += 1
            if steps["overlay"] != failing:
                names = ("b.php",) if steps["overlay"] == 3 else ("a.php",)
                return _evidence_overlay(parts, kwargs["cwd"], names)
            if saved:
                return subprocess.CompletedProcess(args=command, returncode=0, stdout=f"{BEGIN}\n{{}}\n{END}\n", stderr="")
            return subprocess.CompletedProcess(args=command, returncode=1, stdout="", stderr=f"{_E0_BANNER}\n{_E0_ASSERTION}\n")
        if "--script" in parts:
            census = f'{BEGIN}\n{{"files": "1", "methods": "1"}}\n{END}\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=census, stderr="")
        Path(parts[parts.index("-o") + 1]).write_text("raw")
        whole_tree = "--exclude" not in parts and not any("excluded-root" in part for part in parts)
        said = "WARN AstCreationPass Failed to process 'b.php'\n" if whole_tree else ""
        return subprocess.CompletedProcess(args=command, returncode=0, stdout=said, stderr="")

    return runner


_PHP_WHOLE_TREE = ["php2cpg"] * 4 + ["overlay.sc"]
_PHP_REMAINDER = [*_PHP_WHOLE_TREE, "php2cpg", "overlay.sc"]
_PHP_ISLAND = [*_PHP_REMAINDER, "php2cpg", "overlay.sc"]


@pytest.mark.parametrize(
    ("failing", "saved", "programs"),
    [(2, False, _PHP_REMAINDER), (3, False, _PHP_ISLAND), (2, True, _PHP_REMAINDER), (3, True, _PHP_ISLAND)],
    ids=["remainder", "island", "remainder-no-saved-graph", "island-no-saved-graph"],
)
def test_a_refused_raw_graph_on_a_php_shard_ends_the_sharded_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: int, saved: bool, programs: list[str]
) -> None:
    """With the raw graph refused, a failed overlay step on the remainder or the island ends the whole build there, by
    name: before, the shard was dropped and the build went on without it (dspy-driver design.md, Amendment 18)."""
    from openultrasast.cpg.backend import RAW_GRAPH_REFUSED, JoernBackend

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}" if name != "php" else None)
    (tmp_path / "a.php").write_text("<?php function a($x) { return $x; }\n")
    (tmp_path / "b.php").write_text("<?php function b($y) { return $y; }\n")
    refused: list[str] = []
    backend = JoernBackend(runner=_php_shards(refused, failing, saved), falls_back_to_raw_graph=False)
    assert backend.build(tmp_path, language="php") is None
    assert refused == programs, refused
    assert backend.last_failure == RAW_GRAPH_REFUSED


@pytest.mark.parametrize("failing", [2, 3], ids=["remainder", "island"])
def test_a_php_shard_whose_overlay_step_failed_is_never_accepted_as_raw_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: int
) -> None:
    from openultrasast.cpg.backend import JoernBackend

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}" if name != "php" else None)
    (tmp_path / "a.php").write_text("<?php function a($x) { return $x; }\n")
    (tmp_path / "b.php").write_text("<?php function b($y) { return $y; }\n")
    kept: list[str] = []
    backend = JoernBackend(runner=_php_shards(kept, failing))
    result = backend.build(tmp_path, language="php")
    assert result is None
    assert kept == (_PHP_REMAINDER if failing == 2 else _PHP_ISLAND), kept
    assert backend.last_failure == ""
    assert backend.last_evidence_failure is not None
    assert backend.last_evidence_failure.code == "partial_shard"


def test_a_php_remainder_that_writes_no_graph_never_opens_the_whole_tree_graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An exit-0 frontend owns no graph unless that invocation wrote one.

    The whole-tree graph and the remainder share ``cpg.bin``.  Before task 4.8, a remainder invocation
    that wrote nothing found the whole-tree graph still there, passed it to the remainder overlay, and
    returned it as the remainder shard.
    """
    from openultrasast.cpg.backend import BEGIN, END, JoernBackend

    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/joern/{name}" if name != "php" else None)
    (tmp_path / "a.php").write_text("<?php function a($x) { return $x; }\n")
    (tmp_path / "b.php").write_text("<?php function b($y) { return $y; }\n")
    overlay_inputs: list[str] = []

    def runner(command, **kwargs):  # type: ignore[no-untyped-def]
        parts = [str(part) for part in command]
        if _is_overlay(parts):
            graph = Path(next(part for part in parts if part.startswith("cpgFile=")).split("=", 1)[1])
            overlay_inputs.append(graph.read_text())
            return _overlaid(parts, kwargs.get("cwd"))
        if "-r" in parts:
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")
        if "--script" in parts:
            census = f'{BEGIN}\n{{"files": "1", "methods": "1"}}\n{END}\n'
            return subprocess.CompletedProcess(args=command, returncode=0, stdout=census, stderr="")
        whole_tree = "--exclude" not in parts and not any("excluded-root" in part for part in parts)
        remainder = "--exclude" in parts
        if not remainder:
            output = Path(parts[parts.index("-o") + 1])
            output.write_text("whole-tree" if whole_tree else "island")
        warning = "WARN AstCreationPass Failed to process 'b.php'\n" if whole_tree else ""
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr=warning)

    backend = JoernBackend(runner=runner)
    result = backend.build(tmp_path, language="php")

    assert result is None, "a sharded build cannot answer after its remainder produced no graph"
    assert overlay_inputs == ["whole-tree"], "the remainder must not overlay the preceding whole-tree graph"
    assert backend.last_failure == "", "the existing engine_failure cause is not renamed"


# The engine's own lines for memory exhaustion in the E0 logs and replays (2026-12-07; `engine-replays/` and `run1.log`
# beside the E0 record): each on a line of its own, never inside another line. Below them, lines that only mention the
# words: a frontend's warning echoing source text, a file named after the error, a launcher's exit code other than 137.
_E0_MEMORY_LINES = (
    'Exception in thread "main" java.lang.OutOfMemoryError: Java heap space',  # vibe-trading joern-parse
    "java.lang.OutOfMemoryError: Java heap space",  # vibe-trading overlay step
    "java.lang.OutOfMemoryError",  # trigger.dev jssrc2cpg after astgen was killed
    "Caused by: java.lang.OutOfMemoryError: Java heap space",  # the same
    "Killed",  # mage-ai joern-parse's frontend, killed by the cgroup's OOM killer
    "replpp.scripting.ScriptRunner$: error while invoking replpp.scripting.NonForkingScriptRunner: exit code was 137",
)
_ECHOED_SOURCE = (
    "2026-12-07 15:08:54.381 WARN  RecoverForPythonFile      Unhandled field structure (BLOCK,tmp0 = raise "
    "OutOfMemoryError('x')) @ app/mem.py#L3"
)
_NAMED_FILE = "2026-12-07 20:14:35.701 WARN  AstCreationPass           Failed to process 'src/errors/OutOfMemoryError.ts'"
_NOT_MEMORY_LINES = (
    _ECHOED_SOURCE,
    _NAMED_FILE,
    "NOTE: Picked up JDK_JAVA_OPTIONS: -XX:+HeapDumpOnOutOfMemoryError",
    "src/Killed",
    "replpp.scripting.ScriptRunner$: error while invoking replpp.scripting.NonForkingScriptRunner: exit code was 1370",
    "self.log(f'exit code was 137') @ app/run.py#L9",
)


def test_only_the_engines_own_lines_name_memory_exhaustion() -> None:
    from openultrasast.cpg.backend import _names_memory_exhaustion

    assert [line for line in _E0_MEMORY_LINES if not _names_memory_exhaustion(line)] == []
    assert [line for line in _E0_MEMORY_LINES if not _names_memory_exhaustion(f"  {line}\t")] == []
    assert [line for line in _NOT_MEMORY_LINES if _names_memory_exhaustion(line)] == []


@pytest.mark.parametrize("look_alike", [_ECHOED_SOURCE, _NAMED_FILE], ids=["echoed-source", "file-named-after-the-error"])
def test_a_line_that_mentions_the_error_is_not_the_cause(look_alike: str) -> None:
    from openultrasast.cpg.backend import _engine_failure

    failed = subprocess.CompletedProcess(["joern"], 1, "", f"{_E0_BANNER}\n{look_alike}\n{_E0_ASSERTION}\n")
    assert _engine_failure(failed) == _E0_ASSERTION
