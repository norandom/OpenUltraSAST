"""Fixtures shared by the sampling and page tests: a scripted model engine and the guard that blocks the network.

The scripted engine stands for a sampling provider: every request that reaches it is a new sample, answered with the
next line of its script. No test that imports these reaches a network: sockets are blocked and an attempt fails the
test (`no_network`), every API key is removed from the environment, and DSPy reads its price map from its package.
"""

from __future__ import annotations

import os
import socket

import pytest
from dspy.lm15 import Message, Response, TextPart, Usage


class ScriptedEngine:
    """A canonical DSPy engine that records every request it receives and answers each with the next script line.

    A script line that is an exception is raised instead of answered."""

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def complete(self, request):
        self.requests.append(request)
        line = self.script.pop(0)
        if isinstance(line, Exception):
            raise line
        return Response(
            id=f"resp-{len(self.requests)}",
            model="deepseek-flash-2026-12",
            message=Message.assistant([TextPart(line)]),
            finish_reason="stop",
            usage=Usage(input_tokens=1000, output_tokens=100, total_tokens=1100),
        )


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """No test here reaches a network, and an attempt fails the test even when the code that made it caught the error.

    Sockets refuse to resolve or connect, no API key is in the environment, and DSPy reads its model price map from
    its package: `dspy/clients/model_metadata/__init__.py` `_load` (line 44) otherwise fetches the map from GitHub on
    the first priced call or capability read of the process, catches the failure and falls back to the same snapshot.
    """
    attempts: list[object] = []

    def refuse(*args, **kwargs):
        attempts.append(args[1] if len(args) > 1 and isinstance(args[0], socket.socket) else args[:1])
        raise OSError("network blocked in a sampling or page test")

    for owner, name in ((socket.socket, "connect"), (socket.socket, "connect_ex"), (socket, "create_connection"), (socket, "getaddrinfo")):
        monkeypatch.setattr(owner, name, refuse)
    for name in [name for name in os.environ if "API_KEY" in name.upper()]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "true")
    yield attempts
    assert attempts == [], f"a test tried the network: {attempts}"
