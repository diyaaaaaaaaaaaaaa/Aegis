"""Secret-safe assertions for tests.

Never use `assert value not in text` for secrets: on failure pytest prints
both sides. These helpers report only WHERE a match was found, and the
values are wrapped so that their repr is redacted if a traceback shows them.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest


class SecretValues:
    """label -> secret value. repr/str never show the values."""

    def __init__(self, values: dict[str, str]) -> None:
        self._values = {k: v for k, v in values.items() if v}

    def __repr__(self) -> str:
        return f"<SecretValues: {len(self._values)} redacted values: {sorted(self._values)}>"

    __str__ = __repr__

    def __len__(self) -> int:
        return len(self._values)

    def labels(self) -> list[str]:
        return sorted(self._values)

    def items(self) -> Iterator[tuple[str, str]]:
        return iter(self._values.items())


def _walk(obj: Any, path: str) -> Iterator[tuple[str, str]]:
    """Yield (path, text) for every key and string value in a JSON-like object."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{path}.{k} (key)", str(k)
            yield from _walk(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")
    elif obj is not None:
        yield path, str(obj)


def find_matches(values: SecretValues, obj: Any, root: str = "snapshot") -> list[str]:
    """Return 'label in path' strings, never the values themselves."""
    hits = []
    for path, text in _walk(obj, root):
        for label, value in values.items():
            if value in text:
                safe_path = path
                for _, v in values.items():  # a secret used as a key must not leak via the path
                    safe_path = safe_path.replace(v, "<redacted>")
                hits.append(f"secret '{label}' matched in field {safe_path}")
    return hits


def assert_no_secret(values: SecretValues, obj: Any, root: str = "snapshot") -> None:
    __tracebackhide__ = True
    if not len(values):
        pytest.fail("no secret values were provided to check against", pytrace=False)
    hits = find_matches(values, obj, root)
    if hits:
        pytest.fail("secret value found:\n  " + "\n  ".join(hits), pytrace=False)
