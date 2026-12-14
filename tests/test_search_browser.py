import html
import shutil
import subprocess
from pathlib import Path

import pytest

from openultrasast.search import oracles
from openultrasast.search.oracles import BrowserExecutor


def test_browser_launch_failure_is_not_negative(monkeypatch):
    def fail(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, "", "failed")

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(OSError):
        BrowserExecutor(binary="/fake/chromium")('<script>alert("ousast-xss")</script>', "nonce")


def test_browser_error_names_the_first_line_of_chromium_output(monkeypatch):
    # chromium prints its cause first ("No usable sandbox!"), then a stack trace and a register dump.
    stderr = "FATAL:zygote_host_impl_linux.cc:144] No usable sandbox!\n" + "#0 0x0000000000000000\n" * 400 + "[end of stack trace]"

    def run(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, "", stderr)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(OSError, match="No usable sandbox"):
        BrowserExecutor(binary="/fake/chromium")('<script>alert("ousast-xss")</script>', "nonce")


@pytest.mark.skipif(
    not (oracles._CHROMIUM_WRAPPER.exists() and oracles._CHROMIUM_ELF.exists()), reason="Debian Chromium runtime not installed"
)
def test_debian_chromium_wrapper_uses_verified_underlying_elf():
    browser = BrowserExecutor(binary="/usr/bin/chromium")
    assert browser.binary == str(oracles._CHROMIUM_ELF)
    assert not browser.mount_config


@pytest.mark.parametrize(
    "failure",
    [OSError("untrusted system file: writable Chromium ELF"), PermissionError("Chromium ELF unreadable")],
)
def test_chromium_trust_failure_never_falls_back_to_wrapper(monkeypatch, failure):
    def trusted(path, *, executable):
        if path == oracles._CHROMIUM_WRAPPER:
            return b'APPNAME=chromium\nLIBDIR=/usr/lib/$APPNAME\nexec $LIBDIR/$APPNAME "$@"\n'
        raise failure

    monkeypatch.setattr(oracles, "_trusted_system_file", trusted)
    with pytest.raises(type(failure), match=str(failure)):
        oracles._browser_runtime(str(oracles._CHROMIUM_WRAPPER))


def test_chromium_non_elf_target_is_terminal(monkeypatch):
    monkeypatch.setattr(
        oracles,
        "_trusted_system_file",
        lambda path, *, executable: (
            b'APPNAME=chromium\nLIBDIR=/usr/lib/$APPNAME\nexec $LIBDIR/$APPNAME "$@"\n'
            if path == oracles._CHROMIUM_WRAPPER
            else b"#!/bin/sh\n"
        ),
    )
    with pytest.raises(OSError, match="not an ELF"):
        oracles._browser_runtime(str(oracles._CHROMIUM_WRAPPER))


def test_chromium_writable_file_is_untrusted(tmp_path):
    executable = tmp_path / "chromium"
    executable.write_bytes(b"\x7fELF")
    executable.chmod(0o777)
    with pytest.raises(OSError, match="untrusted system file"):
        oracles._trusted_system_file(executable, executable=True)


def test_chromium_validates_wrapper_actual_executable_target(monkeypatch):
    actual = Path("/opt/chromium/chromium")
    calls = []

    def trusted(path, *, executable):
        calls.append(path)
        if path == oracles._CHROMIUM_WRAPPER:
            return b'APPNAME=chromium\nLIBDIR=/opt/$APPNAME\nexec $LIBDIR/$APPNAME "$@"\n'
        if path == actual:
            return b"\x7fELF"
        raise FileNotFoundError(path)

    monkeypatch.setattr(oracles, "_trusted_system_file", trusted)
    assert oracles._browser_runtime(str(oracles._CHROMIUM_WRAPPER)) == (str(actual), False)
    assert calls == [oracles._CHROMIUM_WRAPPER, actual]


@pytest.mark.skipif(not (shutil.which("chromium") or shutil.which("chromium-browser")), reason="chromium not installed")
@pytest.mark.sandbox
def test_real_browser_executes_not_reflects():
    browser = BrowserExecutor()
    payload = '<script>alert("ousast-xss")</script>'
    try:
        observed = browser(payload, "nonce")
    except OSError as exc:
        # A present binary is insufficient on restricted hosts. Only known
        # host permission denials skip; ordinary browser failures remain failures.
        # oracles.py raises a fixed message `from` the launch error: the cause carries the evidence.
        cause = exc.__cause__ or exc
        evidence = " ".join(str(part) for part in (cause, getattr(cause, "stderr", None)))
        denied = next((text for text in ("No usable sandbox", "Operation not permitted", "Permission denied") if text in evidence), None)
        if denied:
            pytest.skip("host denies browser isolation/socket setup: " + denied)
        raise
    assert observed
    assert not browser(html.escape(payload), "nonce")
    assert not browser("<p>nonce</p>", "nonce")


@pytest.mark.parametrize("executed", [False, True])
@pytest.mark.sandbox
def test_marker_is_dom_attribute_not_source_text(monkeypatch, executed):
    import re
    from urllib.parse import unquote

    def run(command, **kwargs):
        assert "--headless" in command and "--dump-dom" in command
        assert "--unshare-all" in command and "--no-sandbox" not in command
        document = unquote(command[-1].split(",", 1)[1])
        attr, value = re.search(r'setAttribute\("([^"]+)","([^"]+)"\)', document).groups()
        root = f'<html {attr}="{value}">' if executed else "<html>"
        return subprocess.CompletedProcess(command, 0, root + document + "</html>", "")

    monkeypatch.setattr(subprocess, "run", run)
    assert BrowserExecutor(binary="/usr/bin/chromium")("<p>reflected nonce</p>", "nonce") is executed
