"""cgroup v2 helpers (loopholes C3, R2).

Plain words
-----------
A cgroup is a named group of processes that the kernel manages together.
RansomGuard uses cgroup v2 for three things:

* its own tools live in one group, so the sensor can ignore (but count)
  their events (C3);
* the harness starts each workload in its own group, a clean "family";
* the responder moves a suspect family into a group and freezes it in one
  step. Unlike SIGSTOP, a frozen group cannot be woken by a sibling process
  sending SIGCONT (R2). ``cgroup.kill`` later kills every member at once.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

RG_GROUP = "ransomguard"


def cgroup2_root() -> Path | None:
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[2] == "cgroup2":
                    return Path(parts[1])
    except OSError:
        pass
    return None


def mount_options() -> list[str]:
    """Options of the cgroup v2 mount. ``favordynmods`` makes moving a process
    into the freeze group about 100x faster (measured: ~14 ms -> ~0.2 ms),
    because the kernel no longer waits for an RCU grace period on each move."""
    try:
        for line in Path("/proc/mounts").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "cgroup2":
                return parts[3].split(",")
    except OSError:
        pass
    return []


def available() -> bool:
    root = cgroup2_root()
    return bool(root and os.access(root, os.W_OK))


def group(*names: str) -> Path:
    root = cgroup2_root()
    if root is None:
        raise RuntimeError("cgroup v2 is not mounted")
    p = root.joinpath(RG_GROUP, *names)
    p.mkdir(parents=True, exist_ok=True)
    return p


def cgroup_id(path: Path) -> int:
    """The id the kernel (and bpftrace's ``cgroup`` builtin) uses: the directory's inode number."""
    return os.stat(path).st_ino


def move(pid: int, path: Path) -> None:
    (path / "cgroup.procs").write_text(f"{pid}\n")


def members(path: Path) -> list[int]:
    try:
        return [int(x) for x in (path / "cgroup.procs").read_text().split()]
    except OSError:
        return []


def own_group() -> Path:
    """Put the calling process into RansomGuard's own tools group and return it."""
    g = group("tools")
    move(os.getpid(), g)
    return g


def freeze(path: Path, timeout: float = 2.0) -> bool:
    (path / "cgroup.freeze").write_text("1\n")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if "frozen 1" in (path / "cgroup.events").read_text():
            return True
        time.sleep(0.002)
    return False


def thaw(path: Path) -> None:
    (path / "cgroup.freeze").write_text("0\n")


def kill(path: Path) -> bool:
    kf = path / "cgroup.kill"
    if kf.exists():
        kf.write_text("1\n")
        return True
    return False


def remove(path: Path, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            path.rmdir()
            return
        except OSError:
            time.sleep(0.02)


def pid_cgroup(pid: int) -> str | None:
    try:
        for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                return line[3:]
    except OSError:
        pass
    return None


def preexec_into(path: Path):
    """For subprocess.Popen(preexec_fn=...): the child joins ``path`` before exec."""
    procs = str(path / "cgroup.procs")

    def _join():
        with open(procs, "w") as f:
            f.write(str(os.getpid()))

    return _join
