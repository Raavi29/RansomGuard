"""Write-path coverage suite (milestone M1, gate G1; loopholes E1, E2).

Plain words
-----------
There are many ways to change a file on Linux, not just ``write()``. For each
way ("write path") we change one test file with the C emulator's
``--coverage`` mode and ask every sensor: did you see that file change, and
did you know which process did it?

An event only counts if it arrived inside the observation window: from the
moment the file's content started to change until 2.5 seconds later, while
the test program is still running. In the "mmap" cases the program closes its
file handle, then writes through the memory mapping and calls msync. In
"mmap_hold" it keeps the mapping until after the window, the way a patient
attacker could, so the "file closed after writing" notice comes too late.

The result is a matrix (write paths x sensors). It is a table in the paper,
and gate G1 passes only when RansomGuard's sensor sees every path, or each
miss is written down with a decision (switch the feature off, or report it).

Run as root on the victim VM (or a test machine)::

    python -m ransomguard.sensor.coverage --root /data/coverage --out results/coverage.json
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

from ransomguard.common import cgroups
from ransomguard.emulator.corpus import MARKER_NAME, MARKER_TEXT

C_EMU = Path(__file__).resolve().parents[1] / "emulator" / "c" / "rg_emulator2"
PATHS = ["write", "pwrite", "writev", "mmap", "mmap_hold", "odirect", "io_uring", "copy_file_range", "sendfile", "splice",
         "truncate", "fallocate"]
CHANGE_TYPES = {"write", "close_w", "truncate", "fallocate", "copy_range", "splice", "sendfile", "mmap_w", "msync",
                "munmap_w", "uring_write", "content", "create", "rename", "unlink"}


def _prepare(root: Path, n: int) -> Path:
    d = root / f"case-{n:02d}"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    (d / MARKER_NAME).write_text(MARKER_TEXT)
    f = d / "victim.txt"
    rnd = random.Random(n)
    f.write_text("".join(rnd.choice("abcdefgh \n") for _ in range(64 * 1024)))
    return d


def run_matrix(root: str, sensors: list[str] | None = None) -> dict:
    root_p = Path(root)
    root_p.mkdir(parents=True, exist_ok=True)
    sensors = sensors or ["ebpf", "fanotify", "inotify"]
    if not C_EMU.exists():
        subprocess.run(["make", "-C", str(C_EMU.parent)], check=True, capture_output=True)
    events: dict[str, list] = {s: [] for s in sensors}
    running = []
    if cgroups.available():
        own = cgroups.cgroup_id(cgroups.own_group())
        workload = cgroups.group("workloads", "coverage")
    else:
        own, workload = 0, None
    if "ebpf" in sensors:
        from ransomguard.sensor.ebpf import EbpfSensor

        s = EbpfSensor(events["ebpf"].append, [str(root_p)], own_cgroup_id=own)
        s.start()
        running.append(s)
    if "fanotify" in sensors:
        from ransomguard.sensor.fanotify import FanotifySensor

        s = FanotifySensor(events["fanotify"].append, [str(root_p)])
        s.start()
        running.append(s)
    if "inotify" in sensors:
        from ransomguard.sensor.inotify import InotifySensor

        s = InotifySensor(events["inotify"].append, [str(root_p)])
        s.start()
        running.append(s)
    time.sleep(0.5)
    rows = []
    env = dict(os.environ, RG_EMULATOR_ALLOW_ROOT="1")
    for i, kind in enumerate(PATHS):
        d = _prepare(root_p, i)
        f = d / "victim.txt"
        before = f.read_bytes()
        marks = {s: len(events[s]) for s in sensors}
        p = subprocess.run([str(C_EMU), "--coverage", kind, "--file", str(f), "--allowed-root", str(root_p)],
                           env=env, capture_output=True, text=True,
                           preexec_fn=cgroups.preexec_into(workload) if workload else None)
        changed = f.read_bytes() != before
        pid, t0, t1 = None, 0, 2**63
        for line in p.stdout.splitlines():
            try:
                info = json.loads(line)
                pid, t0, t1 = info["pid"], info.get("t_modify_start", 0), info.get("t_after", 2**63)
            except (ValueError, KeyError):
                pass
        time.sleep(0.3)
        row = {"path": kind, "rc": p.returncode, "file_changed": changed, "stderr": p.stderr.strip()[:200]}
        for s in sensors:
            new = events[s][marks[s]:]
            # only events at or after the moment the content started to change count:
            # a notification that fired while the file was still unchanged proves nothing
            hits = [e for e in new if e.type in CHANGE_TYPES and e.path == str(f) and t0 <= e.t <= t1]
            attributed = [e for e in hits if pid is not None and e.pid == pid]
            row[s] = "seen+pid" if attributed else ("seen" if hits else "MISSED")
            row[s + "_types"] = sorted({e.type for e in hits})
        rows.append(row)
    for s in running:
        s.stop()
    summary = {}
    for s in sensors:
        tested = [r for r in rows if r["file_changed"]]
        summary[s] = {
            "seen": sum(r[s] != "MISSED" for r in tested),
            "attributed": sum(r[s] == "seen+pid" for r in tested),
            "tested": len(tested),
        }
    return {
        "kernel": os.uname().release,
        "filesystem": subprocess.run(["stat", "-fc", "%T", str(root_p)], capture_output=True, text=True).stdout.strip(),
        "rows": rows,
        "summary": summary,
    }


def to_markdown(res: dict) -> str:
    sensors = list(res["summary"])
    head = "| write path | file changed | " + " | ".join(sensors) + " |\n|---|---|" + "---|" * len(sensors) + "\n"
    body = ""
    for r in res["rows"]:
        body += f"| {r['path']} | {'yes' if r['file_changed'] else 'no (' + (r['stderr'] or 'rc ' + str(r['rc'])) + ')'} | "
        body += " | ".join(r[s] for s in sensors) + " |\n"
    tail = "\n" + "\n".join(
        f"- {s}: saw {v['seen']} of {v['tested']} paths, knew the process for {v['attributed']}"
        for s, v in res["summary"].items()
    )
    return f"Kernel {res['kernel']}, filesystem {res['filesystem']}\n\n" + head + body + tail + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RansomGuard write-path coverage matrix (M1)")
    ap.add_argument("--root", required=True, help="a scratch folder on the filesystem under test")
    ap.add_argument("--out", help="write JSON here (and .md beside it)")
    ap.add_argument("--sensors", default="ebpf,fanotify,inotify")
    args = ap.parse_args(argv)
    res = run_matrix(args.root, args.sensors.split(","))
    md = to_markdown(res)
    print(md)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(res, indent=2))
        Path(args.out).with_suffix(".md").write_text(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
