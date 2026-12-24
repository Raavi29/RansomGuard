"""Small hashing helpers shared by the VM-side code.

The host verifier deliberately does NOT import this module (loophole K5),
so a bug here cannot hide itself from the verifier.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

CHUNK = 1 << 20


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike, follow_symlinks: bool = False) -> str:
    """Hash a file. By default refuses to follow a symlink (loophole C1)."""
    flags = os.O_RDONLY
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def sha256_tree(root: str | os.PathLike, skip_hidden_prefix: str = ".rg") -> dict[str, dict]:
    """Hash every regular file under ``root``.

    Returns ``{relative_path: {"sha256", "size"}}``. Symlinks are recorded as
    links and never followed. Paths starting with ``skip_hidden_prefix`` are
    RansomGuard's own folders (snapshots, canaries) and are skipped.
    """
    root = Path(root)
    out: dict[str, dict] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = [d for d in dirnames if not (rel_dir == Path(".") and d.startswith(skip_hidden_prefix))]
        for name in filenames:
            full = Path(dirpath) / name
            rel = str(full.relative_to(root))
            if full.is_symlink():
                out[rel] = {"symlink": os.readlink(full)}
                continue
            try:
                st = full.stat()
                out[rel] = {"sha256": sha256_file(full), "size": st.st_size}
            except OSError as exc:
                out[rel] = {"error": str(exc)}
    return out
