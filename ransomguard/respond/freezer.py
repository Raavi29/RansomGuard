"""Freeze, thaw and kill a process family (milestone M5/M6, loopholes R2, R4, S6).

Plain words
-----------
Freezing is the first, fast, reversible move. The kernel's cgroup v2 freezer
stops every process in a group in one step, and a frozen process cannot be
woken by another process sending SIGCONT (which is the weakness of the older
SIGSTOP method, R2). If the family turns out to be benign, we thaw it and
count the pause as the cost of a false alarm (R4).

Because a family can keep forking while we gather it, we move members into
the freeze group in a loop until no new member appears, and only then
freeze. A child forked by an already-moved parent lands in the group by
itself, so it cannot escape.

Killing (containment) is a separate call that the responder only makes after
the seal receipt, or a recorded time-out (S6).
"""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path

from ransomguard.common import cgroups


def _children_map() -> dict[int, list[int]]:
    kids: dict[int, list[int]] = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat", "rb") as f:
                data = f.read()
            ppid = int(data[data.rindex(b")") + 2 :].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        kids.setdefault(ppid, []).append(int(d))
    return kids


def descendants(roots: set[int]) -> set[int]:
    kids = _children_map()
    out, todo = set(), list(roots)
    while todo:
        p = todo.pop()
        if p in out:
            continue
        if Path(f"/proc/{p}").exists():
            out.add(p)
        todo.extend(kids.get(p, []))
    return out


class Freezer:
    def __init__(self, use_cgroup: bool | None = None):
        self.use_cgroup = cgroups.available() if use_cgroup is None else use_cgroup
        self.groups: dict[int, Path] = {}
        self.stopped: dict[int, set[int]] = {}

    def freeze(self, family: int, known_members: set[int]) -> dict:
        t0 = time.monotonic_ns()
        roots = {p for p in known_members | {family} if Path(f"/proc/{p}").exists()}
        if self.use_cgroup:
            g = cgroups.group("respond", f"fam-{family}-{t0}")
            self.groups[family] = g
            moved: set[int] = set()
            rounds = 0
            while rounds < 50:
                rounds += 1
                todo = descendants(roots | moved) - set(cgroups.members(g))
                if not todo:
                    break
                for p in todo:
                    try:
                        cgroups.move(p, g)
                        moved.add(p)
                    except OSError:
                        pass  # it exited meanwhile
            ok = cgroups.freeze(g)
            members = cgroups.members(g)
            return {"method": "cgroup2", "group": str(g), "ok": ok, "pids": members, "rounds": rounds,
                    "t_start": t0, "t_frozen": time.monotonic_ns()}
        # fallback: repeated SIGSTOP sweep (a sibling can undo it with SIGCONT: R2)
        stopped: set[int] = set()
        for _ in range(20):
            todo = descendants(roots | stopped) - stopped
            if not todo:
                break
            for p in todo:
                try:
                    os.kill(p, signal.SIGSTOP)
                    stopped.add(p)
                except ProcessLookupError:
                    pass
        self.stopped[family] = stopped
        return {"method": "sigstop", "ok": bool(stopped) or not roots, "pids": sorted(stopped), "t_start": t0,
                "t_frozen": time.monotonic_ns()}

    def is_frozen(self, family: int) -> bool:
        g = self.groups.get(family)
        if g is not None:
            try:
                return "frozen 1" in (g / "cgroup.events").read_text()
            except OSError:
                return False
        return family in self.stopped

    def thaw(self, family: int) -> dict:
        t = time.monotonic_ns()
        g = self.groups.get(family)
        if g is not None:
            cgroups.thaw(g)
            return {"method": "cgroup2", "t": t}
        for p in self.stopped.pop(family, set()):
            try:
                os.kill(p, signal.SIGCONT)
            except ProcessLookupError:
                pass
        return {"method": "sigcont", "t": t}

    def kill(self, family: int) -> dict:
        t = time.monotonic_ns()
        g = self.groups.get(family)
        if g is not None:
            pids = cgroups.members(g)
            used = "cgroup.kill" if cgroups.kill(g) else "sigkill"
            if used == "sigkill":
                for p in pids:
                    try:
                        os.kill(p, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            deadline = time.monotonic() + 3
            while cgroups.members(g) and time.monotonic() < deadline:
                time.sleep(0.01)
            left = cgroups.members(g)
            return {"method": used, "pids": pids, "left": left, "t": t}
        pids = sorted(self.stopped.get(family, set()))
        for p in pids:
            try:
                os.kill(p, signal.SIGKILL)
            except ProcessLookupError:
                pass
        return {"method": "sigkill", "pids": pids, "t": t}

    def cleanup(self, family: int) -> None:
        g = self.groups.pop(family, None)
        if g is not None:
            cgroups.remove(g, timeout=0.5)
