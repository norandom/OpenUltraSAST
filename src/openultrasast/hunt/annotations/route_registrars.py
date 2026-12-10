"""Route registrars owned by the hunter's Joern producer (dspy-driver Amendment 22)."""

from __future__ import annotations

import re
import tomllib
from functools import cache
from pathlib import Path

DEFAULT_ROUTE_REGISTRARS = Path(__file__).with_name("route_registrars.toml")
_REGISTRAR = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){2,}")


class RouteRegistrarLoadError(ValueError):
    """The producer-owned route registrar table is missing or malformed."""


@cache
def load_route_registrars(path: Path | None = None) -> dict[str, tuple[str, ...]]:
    """Load registrar names by canonical source language."""
    table = path or DEFAULT_ROUTE_REGISTRARS
    try:
        payload = tomllib.loads(table.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise RouteRegistrarLoadError(f"invalid producer route registrar table {table}: {error}") from error
    rows = payload.get("route")
    if not isinstance(rows, list) or not rows:
        raise RouteRegistrarLoadError(f"{table} has no route rows")
    by_language: dict[str, tuple[str, ...]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise RouteRegistrarLoadError(f"{table} route row is not a table")
        language = row.get("language")
        if not isinstance(language, str) or not language.strip():
            raise RouteRegistrarLoadError(f"{table} route row has no language")
        language = language.strip().lower()
        if language in by_language:
            raise RouteRegistrarLoadError(f"{table} has two route rows for {language}")
        values = row.get("registrars")
        if not isinstance(values, list) or not values:
            raise RouteRegistrarLoadError(f"{table} route {language} has no registrars")
        if any(not isinstance(value, str) or not _REGISTRAR.fullmatch(value) for value in values):
            raise RouteRegistrarLoadError(f"{table} route {language}: a registrar is package.Class.method")
        if len(values) != len(set(values)):
            raise RouteRegistrarLoadError(f"{table} route {language} has duplicate registrars")
        by_language[language] = tuple(sorted(values))
    return by_language
