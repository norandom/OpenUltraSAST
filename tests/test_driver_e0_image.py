"""E0 in the shipped image (marker docker): the stamp is there, it describes the files, and E0 refuses as it says.

Cheap: no engine runs and no book is read. It proves what the unit tests cannot: that the image built from this
checkout carries a stamp its own files digest to, holds the driver's modules as they are on disk, and that E0 in it
admits the stamp's digest and refuses another, refuses a key, and refuses a guard whose sources are not mounted.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

IMAGE = "openultrasast:dev"
REPO_ROOT = Path(__file__).resolve().parents[1]
# Every driver module on disk, so a new one cannot fall outside the in-image check.
MODULES = tuple(sorted(path.name for path in (REPO_ROOT / "benchmarks" / "driver").glob("*.py")))


def _in_image(*arguments: str, env: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
    command = ["docker", "run", "--rm", "--network", "none", "--memory", "1g", "--entrypoint", "python"]
    command += [part for item in env for part in ("-e", item)]
    try:
        return subprocess.run([*command, IMAGE, *arguments], capture_output=True, text=True, timeout=300, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        pytest.skip(f"no docker daemon to run the shipped image: {error}")


@pytest.fixture(scope="module")
def stamp_digest() -> str:
    try:
        found = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        pytest.skip(f"no docker daemon to run the shipped image: {error}")
    if found.returncode != 0:
        pytest.skip(f"the {IMAGE} image is absent: {(found.stderr or '').strip()[:160]}")
    shown = _in_image("-m", "benchmarks.driver.image_stamp", "show")
    assert shown.returncode == 0, shown.stderr[-2000:]
    digest = shown.stdout.strip()
    assert re.fullmatch(r"[0-9a-f]{64}", digest), shown.stdout
    return digest


@pytest.mark.docker
def test_the_image_holds_the_driver_as_it_is_on_disk(stamp_digest):
    script = (
        "import hashlib, pathlib, json; driver = pathlib.Path('/app/benchmarks/driver'); "
        f"print(json.dumps({{name: hashlib.sha256((driver / name).read_bytes()).hexdigest() for name in {MODULES!r}}}))"
    )
    done = _in_image("-c", script)
    assert done.returncode == 0, done.stderr[-2000:]
    disk = {name: hashlib.sha256((REPO_ROOT / "benchmarks/driver" / name).read_bytes()).hexdigest() for name in MODULES}
    assert json.loads(done.stdout) == disk


@pytest.mark.docker
def test_e0_in_the_image_admits_its_stamp_and_refuses_the_rest(stamp_digest):
    run = ("-m", "benchmarks.driver.e0", "--store", "/tmp/store", "--out", "/tmp/out")
    # The stamp's digest is admitted, and the run stops at the guard, whose sources the image leaves out.
    admitted = _in_image(*run, env=(f"OUSAST_ENGINE_IMAGE_DIGEST={stamp_digest}", "DEEPSEEK_API_KEY=", "OPENROUTER_API_KEY="))
    assert admitted.returncode == 2, admitted.stderr[-2000:]
    assert "the reserved-repository guard cannot run" in admitted.stderr
    other = _in_image(*run, env=("OUSAST_ENGINE_IMAGE_DIGEST=" + "ab" * 32,))
    assert other.returncode == 2 and "does not match the image stamp" in other.stderr
    keyed = _in_image(*run, env=(f"OUSAST_ENGINE_IMAGE_DIGEST={stamp_digest}", "OPENROUTER_API_KEY=not-a-key"))
    assert keyed.returncode == 2 and "OPENROUTER_API_KEY set" in keyed.stderr and "not-a-key" not in keyed.stderr


@pytest.mark.docker
def test_e0_in_the_image_refuses_an_engine_off_the_stamped_roots(stamp_digest):
    """In the image every engine program resolves under the stamped roots (the admitted run above stops at the guard,
    after the engine check); a joern put first on PATH, a JAVA_HOME elsewhere, or a PYTHONPATH refuses the run."""
    run = ("-m", "benchmarks.driver.e0", "--store", "/tmp/store", "--out", "/tmp/out")
    asserted = f"OUSAST_ENGINE_IMAGE_DIGEST={stamp_digest}"
    script = (
        "import os, subprocess, sys; os.makedirs('/tmp/elsewhere'); path = '/tmp/elsewhere/joern'; "
        "open(path, 'w').write('#!/bin/sh\\nexit 0\\n'); os.chmod(path, 0o755); "
        "env = {**os.environ, 'PATH': '/tmp/elsewhere:' + os.environ['PATH']}; "
        f"done = subprocess.run([sys.executable, *{run!r}], env=env, capture_output=True, text=True); "
        "print(done.returncode); print(done.stderr)"
    )
    shadowed = _in_image("-c", script, env=(asserted,))
    assert shadowed.returncode == 0, shadowed.stderr[-2000:]
    code, _, said = shadowed.stdout.partition("\n")
    assert code == "2" and "the engine's joern" in said and "/tmp/elsewhere/joern" in said
    java_home = _in_image(*run, env=(asserted, "JAVA_HOME=/usr"))
    assert java_home.returncode == 2 and "JAVA_HOME" in java_home.stderr
    python_path = _in_image(*run, env=(asserted, "PYTHONPATH=/tmp"))
    assert python_path.returncode == 2 and "PYTHONPATH is set" in python_path.stderr


@pytest.mark.docker
def test_the_image_stamp_keeps_the_package_and_the_driver_out_of_the_engine_digest(stamp_digest):
    """Amendment 17 in the built image: `show` prints the engine digest, `show --all` both; the code digest's roots are
    the installed package (its directory, its dist-info, its scripts) and the driver, and none of them is digested in
    the engine part, which keeps the engine, the JDK and /venv."""
    shown = _in_image("-m", "benchmarks.driver.image_stamp", "show", "--all")
    assert shown.returncode == 0, shown.stderr[-2000:]
    engine, code = shown.stdout.splitlines()
    assert engine == f"engine {stamp_digest}" and re.fullmatch(r"code [0-9a-f]{64}", code) and code != f"code {stamp_digest}"
    script = (
        "import json, openultrasast, benchmarks.driver; from benchmarks.driver import image_stamp as s; "
        "stamp = s.read_stamp(s.STAMP_PATH); print(json.dumps({'roots': stamp['roots'], 'paths': stamp['code']['paths'], "
        "'package': openultrasast.__file__, 'driver': benchmarks.driver.__file__}))"
    )
    done = _in_image("-c", script)
    assert done.returncode == 0, done.stderr[-2000:]
    found = json.loads(done.stdout)
    assert found["roots"] == ["/opt/joern-cli", "/opt/java/openjdk", "/venv"]
    paths = found["paths"]
    assert "/app/benchmarks/driver" in paths
    assert any(re.fullmatch(r"/venv/lib/python3\.\d+/site-packages/openultrasast", path) for path in paths)
    assert any(re.fullmatch(r"/venv/lib/python3\.\d+/site-packages/openultrasast-[^/]+\.dist-info", path) for path in paths)
    assert "/venv/bin/ousast" in paths
    # The code that runs lies under the stamped code, so `verify_running` admits it.
    assert any(found["package"].startswith(path + "/") for path in paths)
    assert found["driver"].startswith("/app/benchmarks/driver/")
