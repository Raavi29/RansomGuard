"""Safety guards for the emulator (loophole P2).

Plain words
-----------
The emulator really encrypts files, so it must be impossible to point it at
anything except the lab's pretend data. Before touching a single byte it
checks, and refuses if any check fails:

1. marker   the target folder holds the lab marker file with the exact text
2. path     the target is inside an allowed root (default /data); every file
            it would touch resolves inside the target; symlinks are never
            followed
3. escrow   the encryption key reached the host first (no escrow, no attack)
4. cap      at most ``max_files`` files and ``max_bytes`` bytes
5. user     it refuses to run as root, except for the separate root-attacker
            experiment (P12) or an explicit test switch

Each guard has a test that tries to break it (tests/v1/test_emulator.py).
"""

from __future__ import annotations

import os
from pathlib import Path

from ransomguard.emulator.corpus import MARKER_NAME, MARKER_TEXT

DEFAULT_ALLOWED_ROOTS = ("/data",)


class GuardError(RuntimeError):
    pass


def check_target(target: str | os.PathLike, allowed_roots: tuple[str, ...] = DEFAULT_ALLOWED_ROOTS) -> Path:
    t = Path(target)
    if t.is_symlink():
        raise GuardError("target is a symlink")
    real = Path(os.path.realpath(t))
    if not real.is_dir():
        raise GuardError("target is not a folder")
    roots = [Path(os.path.realpath(r)) for r in allowed_roots]
    if not any(real == r or r in real.parents for r in roots):
        raise GuardError(f"target {real} is outside the allowed roots {allowed_roots}")
    if real in (Path("/"), Path.home()):
        raise GuardError("refusing a system or home folder")
    marker = real / MARKER_NAME
    if marker.is_symlink() or not marker.is_file() or marker.read_text() != MARKER_TEXT:
        raise GuardError("lab marker file missing or wrong")
    return real


def check_user(allow_root: bool) -> None:
    if os.geteuid() == 0 and not allow_root:
        raise GuardError("refusing to run as root (attacker v1 is an ordinary user)")


def list_targets(real_target: Path, max_files: int, max_bytes: int) -> list[Path]:
    files: list[Path] = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(real_target, followlinks=False):
        rel = Path(dirpath).relative_to(real_target)
        # never touch RansomGuard's own folders (snapshots, spool, canaries are in .rg*)
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".rg"))
        for n in sorted(filenames):
            if n == MARKER_NAME or n.startswith("README_RESTORE") or n.startswith(".rg"):
                continue
            p = Path(dirpath) / n
            if p.is_symlink() or not p.is_file():
                continue
            if Path(os.path.realpath(p)).parent != Path(os.path.realpath(dirpath)):
                continue
            files.append(p)
            total += p.stat().st_size
            if len(files) > max_files:
                raise GuardError(f"more than {max_files} files: refusing (file cap)")
            if total > max_bytes:
                raise GuardError(f"more than {max_bytes} bytes: refusing (size cap)")
    return files


def check_inside(real_target: Path, path: Path) -> None:
    """Called again right before each file is opened (catches swaps to symlinks)."""
    if path.is_symlink():
        raise GuardError(f"{path} became a symlink")
    real = Path(os.path.realpath(path))
    if real_target not in real.parents:
        raise GuardError(f"{path} resolves outside the target")
