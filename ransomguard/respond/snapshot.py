"""Snapshots of /data (milestones M5 and M7, loopholes S1, S2, S4, C1, C2).

Plain words
-----------
A snapshot is a frozen, read-only picture of the data folder at one moment.
On Btrfs it is instant and costs almost no space at first, because it shares
unchanged blocks with the live folder ("copy-on-write").

RansomGuard takes snapshots on a timer, plus one "incident snapshot" the
moment it freezes a suspect. Evidence files are read from the incident
snapshot, never from the live folder, so nothing can change them while we
hash them (C2), and a planted symlink cannot trick us (C1).

Snapshots live outside the data folder, in a place only root can open (S2).
When Btrfs is not available (for example in tests), a slower copy is used
instead and the record says so.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path


def is_btrfs_subvolume(path: str | os.PathLike) -> bool:
    try:
        fs = subprocess.run(["stat", "-fc", "%T", str(path)], capture_output=True, text=True).stdout.strip()
        if fs != "btrfs":
            return False
        return os.stat(path).st_ino == 256  # a subvolume root always has inode 256
    except OSError:
        return False


class SnapshotManager:
    def __init__(self, data_dir: str | os.PathLike, snap_dir: str | os.PathLike, keep: int = 20,
                 min_free_bytes: int = 256 * 1024 * 1024, backend: str | None = None):
        self.data = Path(data_dir)
        self.snap_dir = Path(snap_dir)
        self.snap_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.snap_dir, 0o700)
        self.backend = backend or ("btrfs" if is_btrfs_subvolume(self.data) else "copy")
        self.keep = keep
        self.min_free = min_free_bytes
        self.taken: list[dict] = []

    def free_bytes(self) -> int:
        st = os.statvfs(self.snap_dir)
        return st.f_bavail * st.f_frsize

    def take(self, name: str, kind: str = "periodic") -> dict:
        dest = self.snap_dir / name
        t0 = time.monotonic_ns()
        free = self.free_bytes()
        if free < self.min_free:
            return {"name": name, "ok": False, "error": "snapshot area full", "free_bytes": free, "t": t0}  # S4
        if self.backend == "btrfs":
            r = subprocess.run(["btrfs", "subvolume", "snapshot", "-r", str(self.data), str(dest)],
                               capture_output=True, text=True)
            ok = r.returncode == 0
            err = r.stderr.strip()[:200]
        else:
            try:
                shutil.copytree(self.data, dest, symlinks=True, copy_function=shutil.copy2,
                                ignore=shutil.ignore_patterns(".rg*"))
                for dirpath, dirnames, filenames in os.walk(dest):
                    for n in filenames:
                        p = os.path.join(dirpath, n)
                        if not os.path.islink(p):
                            os.chmod(p, 0o444)
                ok, err = True, ""
            except OSError as exc:
                ok, err = False, str(exc)
        rec = {"name": name, "kind": kind, "backend": self.backend, "path": str(dest), "ok": ok, "t": t0,
               "t_done": time.monotonic_ns(), "free_bytes": free}
        if err:
            rec["error"] = err
        if ok:
            self.taken.append(rec)
            self._retain()
        return rec

    def _retain(self) -> None:
        periodic = [s for s in self.taken if s["kind"] == "periodic"]
        while len(periodic) > self.keep:
            old = periodic.pop(0)
            self.delete(old["name"])
            self.taken.remove(old)

    def delete(self, name: str) -> None:
        p = self.snap_dir / name
        if self.backend == "btrfs":
            subprocess.run(["btrfs", "subvolume", "delete", str(p)], capture_output=True)
        else:
            for dirpath, dirnames, filenames in os.walk(p):
                os.chmod(dirpath, 0o755)
                for n in filenames:
                    fp = os.path.join(dirpath, n)
                    if not os.path.islink(fp):
                        os.chmod(fp, 0o644)
            shutil.rmtree(p, ignore_errors=True)

    def before(self, t_ns: int) -> dict | None:
        """Newest good snapshot taken (finished) before time t (S1)."""
        good = [s for s in self.taken if s["ok"] and s["t_done"] < t_ns]
        return good[-1] if good else None

    def path_in(self, snap: dict, live_path: str) -> Path:
        rel = os.path.relpath(live_path, self.data)
        if rel.startswith(".."):
            raise ValueError("path outside data folder")
        return Path(snap["path"]) / rel

    def info(self, snap: dict) -> dict:
        out = dict(snap)
        if self.backend == "btrfs" and snap.get("ok"):
            r = subprocess.run(["btrfs", "subvolume", "show", snap["path"]], capture_output=True, text=True)
            for line in r.stdout.splitlines():
                line = line.strip()
                for key in ("UUID:", "Generation:", "Creation time:"):
                    if line.startswith(key) and not line.startswith("Parent UUID") and not line.startswith("Received UUID"):
                        out[key.rstrip(":").lower().replace(" ", "_")] = line.split(":", 1)[1].strip()
        return out

    def save_index(self, where: str | os.PathLike) -> None:
        Path(where).write_text(json.dumps(self.taken, indent=2))
