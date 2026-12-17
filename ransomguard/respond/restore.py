"""Per-file restore and recovery check (milestone M7, loopholes S1, S3, S5).

Plain words
-----------
After the suspect is sealed and killed, we put damaged files back.

* Per file, not whole folder: for each original file the family touched, we
  look up (in the chain) when the family first touched it, and take that file
  from the newest snapshot finished *before* that moment. A slow attack can
  already have poisoned later snapshots; this rule skips them (S1).
* Files the family created (encrypted copies, ransom notes, droppers) are
  never "restored": they are moved to a quarantine folder outside /data and
  kept as evidence (S3).
* Files the family never touched are left alone, so later good edits by
  other programs survive (S5).

Then every baseline file is hashed again. A file counts as recovered only if
its hash equals the baseline. Everything else is listed as lost, with the
reason. Autostart places (cron, systemd user units, shell start files) are
compared with their baseline hashes too.
"""

from __future__ import annotations

import os
import shutil
import stat
import time
from pathlib import Path

from ransomguard.common.encoding import field
from ransomguard.common.hashing import sha256_file
from ransomguard.respond.snapshot import SnapshotManager


def plan(touched: dict[str, int], origin_of: dict[str, str], originals: set[str], canaries: set[str],
         snaps: SnapshotManager) -> dict:
    """``touched``: live path -> first time (ns) the family touched it."""
    first: dict[str, int] = {}
    copies: dict[str, list[str]] = {}
    created: list[str] = []
    for p, t in touched.items():
        o = origin_of.get(p, p)
        if o in originals or o in canaries:
            first[o] = min(t, first.get(o, t))
            if p != o:
                copies.setdefault(o, []).append(p)
        else:
            created.append(p)
    actions = []
    for o, t in sorted(first.items()):
        snap = snaps.before(t)
        actions.append({"file": o, "first_touch_t": t, "snapshot": snap["name"] if snap else None,
                        "copies": copies.get(o, []), "canary": o in canaries})
    return {"restore": actions, "quarantine": sorted(set(created))}


def _atomic_copy(src: Path, dst: Path) -> None:
    st = os.lstat(src)
    tmp = dst.with_name(f".rg-restore-{os.getpid()}-{time.monotonic_ns()}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW)) as fi, open(tmp, "xb") as fo:
        shutil.copyfileobj(fi, fo, 1 << 20)
    os.chmod(tmp, st.st_mode & 0o7777 | 0o200)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except PermissionError:
        pass
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, dst)


def execute(p: dict, snaps: SnapshotManager, quarantine_dir: str | os.PathLike) -> dict:
    qdir = Path(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    os.chmod(qdir, 0o700)
    done, failed, quarantined = [], [], []
    for path in p["quarantine"]:
        src = Path(path)
        try:
            st = os.lstat(src)
        except OSError:
            continue
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
            continue  # never move a folder: it holds other people's files
        dest = qdir / (f"{len(quarantined):05d}-" + src.name.replace("/", "_"))
        try:
            shutil.move(str(src), dest)
            os.chmod(dest, 0o400) if not dest.is_symlink() else None
            quarantined.append({"from": field(path), "to": str(dest)})
        except OSError as exc:
            failed.append({"file": field(path), "error": exc.strerror, "action": "quarantine"})
    snap_by_name = {s["name"]: s for s in snaps.taken}
    for a in p["restore"]:
        o = a["file"]
        for c in a["copies"]:
            cp = Path(c)
            if cp.is_file() and not cp.is_symlink() and str(cp) != o:
                dest = qdir / (f"{len(quarantined):05d}-" + cp.name)
                shutil.move(str(cp), dest)
                quarantined.append({"from": field(c), "to": str(dest), "renamed_copy_of": field(o)})
        if a["snapshot"] is None:
            failed.append({"file": field(o), "error": "no snapshot from before the first malicious touch"})
            continue
        src = snaps.path_in(snap_by_name[a["snapshot"]], o)
        if not src.exists() or src.is_symlink():
            failed.append({"file": field(o), "error": "not in the chosen snapshot"})
            continue
        try:
            _atomic_copy(src, Path(o))
            done.append({"file": field(o), "from_snapshot": a["snapshot"]})
        except OSError as exc:
            failed.append({"file": field(o), "error": exc.strerror})
    return {"restored": done, "failed": failed, "quarantined": quarantined}


def verify(baseline: dict, data_root: str | os.PathLike, touched_by_family: set[str] | None = None,
           autostart_baseline: dict | None = None) -> dict:
    root = Path(data_root)
    ok, lost = [], []
    for rel, info in baseline["files"].items():
        p = root / rel
        if not p.exists() or p.is_symlink():
            lost.append({"file": rel, "reason": "missing"})
            continue
        try:
            h = sha256_file(p)
        except OSError as exc:
            lost.append({"file": rel, "reason": exc.strerror})
            continue
        if h == info["sha256"]:
            ok.append(rel)
        else:
            why = "differs from baseline"
            if touched_by_family is not None and str(p) not in touched_by_family:
                why += " (not touched by the suspect family: likely a benign edit)"
            lost.append({"file": rel, "reason": why})
    auto = []
    for path, h in (autostart_baseline or {}).items():
        now = sha256_file(path) if os.path.exists(path) else None
        if now != h:
            auto.append({"path": field(path), "baseline": h, "now": now})
    return {"ok": len(ok), "lost": lost, "total": len(baseline["files"]), "autostart_changed": auto}


AUTOSTART_GLOBS = [".bashrc", ".profile", ".bash_profile", ".config/autostart/*", ".config/systemd/user/*"]


def autostart_manifest(user_home: str, user: str) -> dict:
    out = {}
    home = Path(user_home)
    for g in AUTOSTART_GLOBS:
        for p in home.glob(g):
            if p.is_file():
                out[str(p)] = sha256_file(p)
    cron = Path("/var/spool/cron/crontabs") / user
    out[str(cron)] = sha256_file(cron) if cron.exists() else None
    return out
