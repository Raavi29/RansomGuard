"""Start a workload the way the lab does: as the victim user, in its own cgroup.

Plain words
-----------
Every workload (attack profile or benign job) runs

* as the ordinary user ``rgvictim``, never as root (the emulator refuses
  root unless the root-attacker experiment P12 is chosen);
* in its own cgroup under ``ransomguard/workloads/``, so its CPU and memory
  can be measured and it is never mixed up with RansomGuard's own processes
  (which the sensor ignores).

The cgroup move has to happen while the child is still root, so the child
first joins the cgroup and only then drops to the victim user.
"""

from __future__ import annotations

import os
import pwd
import subprocess
from pathlib import Path

from ransomguard.common import cgroups

VICTIM = "rgvictim"


def ensure_user(name: str = VICTIM) -> tuple[int, int]:
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        subprocess.run(["useradd", "--create-home", "--shell", "/bin/bash", name], check=True, capture_output=True)
        pw = pwd.getpwnam(name)
    return pw.pw_uid, pw.pw_gid


def _preexec(cg: Path | None, uid: int | None, gid: int | None):
    def run():
        if cg is not None:
            with open(cg / "cgroup.procs", "w") as f:
                f.write("0")
        if gid is not None:
            os.setgroups([])
            os.setgid(gid)
        if uid is not None:
            os.setuid(uid)
    return run


def spawn(cmd: list[str], *, user: str | None = VICTIM, cgroup_name: str | None = None, env: dict | None = None,
          cwd: str | None = None, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text: bool = True) -> subprocess.Popen:
    uid = gid = None
    if user is not None and os.geteuid() == 0:
        pw = pwd.getpwnam(user)
        uid, gid = pw.pw_uid, pw.pw_gid
    cg = cgroups.group("workloads", cgroup_name) if cgroup_name and cgroups.available() else None
    e = dict(env or os.environ)
    if uid is not None:
        e.update(HOME=pwd.getpwuid(uid).pw_dir, USER=user, LOGNAME=user)
    return subprocess.Popen(cmd, env=e, cwd=cwd, stdout=stdout, stderr=stderr, text=text,
                            preexec_fn=_preexec(cg, uid, gid))


def workload_usage(cgroup_name: str) -> dict:
    """CPU time and peak memory of a finished workload (for the overhead table)."""
    if not cgroups.available():
        return {}
    g = cgroups.group("workloads", cgroup_name)
    out = {}
    try:
        for line in (g / "cpu.stat").read_text().splitlines():
            k, v = line.split()
            if k in ("usage_usec", "user_usec", "system_usec"):
                out[k] = int(v)
    except OSError:
        pass
    for name in ("memory.peak", "memory.max_usage_in_bytes"):
        try:
            out["memory_peak"] = int((g / name).read_text().strip())
            break
        except (OSError, ValueError):
            continue
    return out
