"""Sensor event model and process families (loopholes E7, E8).

Plain words
-----------
Every sensor turns what the kernel reports into the same small ``Event``.

A *family* is a process plus every process it started, and their children,
and so on. Ransomware can split its work across many short-lived processes
(profile P3, P7), so RansomGuard scores the whole family, never one PID.
Families are fixed at fork time: a child stays in its parent's family even if
the parent exits or the child calls itself something harmless.

A new family starts when an *anchor* starts a process. Anchors are PID 1,
processes that were already running when the sensor started (system
services, login shells), and the lab harness that launches each workload.

Identity is the SHA-256 of the program file at exec time, plus command line
and ancestry, never the process name, which anyone can change (E8).
"""

from __future__ import annotations

import hashlib
import os
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ransomguard.common.encoding import field as enc_field


@dataclass
class Event:
    type: str
    t: int  # CLOCK_MONOTONIC ns (kernel time for the eBPF sensor)
    pid: int = 0
    tid: int = 0
    family: int | None = None
    uid: int | None = None
    path: str | None = None
    path2: str | None = None  # rename target
    fd: int | None = None
    nbytes: int | None = None
    count: int | None = None
    src: str = "ebpf-sys"
    quality: str = "proc"  # proc | kernel | kernel-truncated | unresolved
    extra: dict = field(default_factory=dict)

    def to_body(self) -> dict:
        """JSON body for the chain; attacker-controlled strings are encoded (T7)."""
        d = asdict(self)
        d["path"] = enc_field(self.path) if self.path is not None else None
        d["path2"] = enc_field(self.path2) if self.path2 is not None else None
        return {k: v for k, v in d.items() if v is not None and v != {}}


WRITE_TYPES = {"write", "close_w", "truncate", "fallocate", "copy_range", "splice", "sendfile", "mmap_w", "msync",
               "munmap_w", "uring_write", "content", "open_w"}


def proc_ppid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            data = f.read()
        # the command name is in parentheses and may contain spaces or ')'
        rest = data[data.rindex(b")") + 2 :].split()
        return int(rest[1])
    except (OSError, ValueError, IndexError):
        return None


class FamilyTracker:
    def __init__(self, extra_anchors: set[int] | None = None, snapshot_existing: bool = True):
        self._lock = threading.Lock()
        self.anchors: set[int] = {1} | set(extra_anchors or ())
        if snapshot_existing:
            for d in os.listdir("/proc"):
                if d.isdigit():
                    self.anchors.add(int(d))
        self.family: dict[int, int] = {}
        self.parent: dict[int, int] = {}
        self.exe: dict[int, dict] = {}

    def add_anchor(self, pid: int) -> None:
        with self._lock:
            self.anchors.add(pid)
            self.family.pop(pid, None)

    def on_fork(self, parent: int, child: int) -> int:
        with self._lock:
            self.parent[child] = parent
            if parent in self.anchors:
                fam = child
            else:
                fam = self.family.get(parent) or self._resolve_locked(parent)
            self.family[child] = fam
            return fam

    def family_of(self, pid: int) -> int:
        with self._lock:
            if pid in self.family:
                return self.family[pid]
            return self._resolve_locked(pid)

    def _resolve_locked(self, pid: int, depth: int = 0) -> int:
        """Fallback when no fork was seen: walk the /proc parent chain."""
        if pid in self.family:
            return self.family[pid]
        if pid in self.anchors or depth > 64:
            return pid
        ppid = self.parent.get(pid) or proc_ppid(pid)
        if ppid is None or ppid in self.anchors or ppid <= 1:
            fam = pid
        else:
            fam = self._resolve_locked(ppid, depth + 1)
        self.family[pid] = fam
        return fam

    def members(self, fam: int) -> list[int]:
        with self._lock:
            return [p for p, f in self.family.items() if f == fam]


_exe_cache: dict[tuple, str] = {}


def exe_identity(pid: int) -> dict:
    """SHA-256 of the program file a process runs (cached by file identity)."""
    try:
        st = os.stat(f"/proc/{pid}/exe")
        key = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
        digest = _exe_cache.get(key)
        if digest is None:
            h = hashlib.sha256()
            with open(f"/proc/{pid}/exe", "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""):
                    h.update(b)
            digest = h.hexdigest()
            _exe_cache[key] = digest
        path = os.readlink(f"/proc/{pid}/exe")
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:8]
        return {"exe_sha256": digest, "exe": enc_field(path), "argv": [enc_field(a) for a in cmd if a]}
    except OSError as exc:
        return {"exe_error": exc.strerror or str(exc)}
