"""Safe handling of attacker-controlled bytes (loophole T7, L2).

File names, command lines and note text come from the attacker. They can hold
newlines, fake JSON, invalid UTF-8 or text meant to trick an LLM. We never
store them as plain text inside a record. Instead we store:

* ``raw``: the exact bytes, base64-encoded, so nothing is lost; and
* ``show``: an escaped, length-capped copy that is safe to print.

Only ``raw`` is evidence. ``show`` is a convenience for people.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Union

BytesLike = Union[bytes, bytearray, memoryview, str, os.PathLike]

SHOW_LIMIT = 200


def to_bytes(value: BytesLike) -> bytes:
    """Turn a str/path/bytes into bytes without losing anything.

    ``os.fsencode`` keeps the "surrogateescape" round trip, so a file name
    with invalid UTF-8 comes back as the exact bytes on disk.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if isinstance(value, bytes):
        return value
    return os.fsencode(value)


def enc(value: BytesLike | None) -> str | None:
    """Encode raw bytes as ``b64:<base64>``. ``None`` stays ``None``."""
    if value is None:
        return None
    return "b64:" + base64.b64encode(to_bytes(value)).decode("ascii")


def dec(value: str | None) -> bytes | None:
    """Reverse :func:`enc`. Raises ``ValueError`` on anything else."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.startswith("b64:"):
        raise ValueError("not an encoded field")
    return base64.b64decode(value[4:].encode("ascii"), validate=True)


def dec_path(value: str | None) -> str | None:
    """Decode to a str path usable with ``open`` (surrogateescape kept)."""
    raw = dec(value)
    return None if raw is None else os.fsdecode(raw)


def show(value: BytesLike | None, limit: int = SHOW_LIMIT) -> str | None:
    """Escaped, printable, length-capped copy for humans. Never evidence."""
    if value is None:
        return None
    raw = to_bytes(value)
    cut = raw[:limit]
    text = cut.decode("utf-8", errors="backslashreplace")
    # Make control characters visible so a name cannot fake a new log line.
    safe = "".join(
        ch if (ch.isprintable() and ch not in "  ") else ch.encode("unicode_escape").decode("ascii")
        for ch in text
    )
    if len(raw) > limit:
        safe += f"...[{len(raw) - limit} more bytes]"
    return safe


def field(value: BytesLike | None) -> dict | None:
    """Return ``{"raw": ..., "show": ...}`` for an attacker-controlled value."""
    if value is None:
        return None
    return {"raw": enc(value), "show": show(value)}


def canonical(obj: Any) -> bytes:
    """Canonical JSON bytes used for every hash and MAC.

    Sorted keys, no spaces, ASCII only. Two programs that agree on this
    function agree on every hash.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
