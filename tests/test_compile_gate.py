"""Compile-gate configuration must not add bytecode to validated source trees."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _compile_step(content: str, marker: str) -> str:
    lines = content.splitlines()
    index = next(index for index, line in enumerate(lines) if marker in line)
    return "\n".join(lines[max(0, index - 4) : index + 1])


def test_repository_compile_gates_redirect_bytecode_outside_the_source_tree() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    dagger = (ROOT / "dagger/ci.py").read_text()

    workflow_compile = _compile_step(workflow, "python -m compileall")
    dagger_compile = _compile_step(dagger, '"-m", "compileall"')
    assert "PYTHONPYCACHEPREFIX: ${{ runner.temp }}/openultrasast-compile-pycache" in workflow_compile
    assert '.with_env_variable("PYTHONPYCACHEPREFIX", "/tmp/openultrasast-compile-pycache")' in dagger_compile
