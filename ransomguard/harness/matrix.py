"""One command for a whole study (milestone M8, gate G3).

    sudo python -m ransomguard.harness.matrix --plan plans/container-pilot.json --out results/container-pilot

Plain words
-----------
The plan file lists which workloads to run, how often, in which mode. This
runs every entry, writes one result file per run, then computes the summary
tables (``summary.json``, ``summary.md``) and a *run manifest*: the code
version, machine, kernel, tool versions and the hash of the plan and of the
pre-registration file. With the manifest, anyone can see exactly what
produced the numbers. If a pre-registration file is named in the plan, the
run refuses to start when its hash differs from the one in the plan (G3).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

from ransomguard import __version__
from ransomguard.common import cgroups
from ransomguard.harness import metrics
from ransomguard.harness.lab import REPO, RunSpec, run_one


def _cmd(args: list[str]) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=10).stdout.strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unavailable"


def manifest(plan_path: Path, plan: dict) -> dict:
    git = lambda *a: _cmd(["git", "-C", str(REPO), *a])  # noqa: E731
    pre = plan.get("preregistration")
    return {
        "ransomguard_version": __version__,
        "git_commit": git("rev-parse", "HEAD"),
        "git_dirty": bool(subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                                         text=True).stdout.strip()),
        "plan": str(plan_path), "plan_sha256": hashlib.sha256(plan_path.read_bytes()).hexdigest(),
        "preregistration": pre,
        "preregistration_sha256": hashlib.sha256((REPO / pre).read_bytes()).hexdigest() if pre and (REPO / pre).exists() else None,
        "kernel": platform.release(), "machine": platform.machine(), "cpus": os.cpu_count(),
        "mem_total_kb": next((int(x.split()[1]) for x in Path("/proc/meminfo").read_text().splitlines()
                              if x.startswith("MemTotal")), None),
        "python": sys.version.split()[0], "bpftrace": _cmd(["bpftrace", "--version"]),
        "btrfs_progs": _cmd(["btrfs", "--version"]), "cgroup2_options": cgroups.mount_options(),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def expand(plan: dict) -> list[RunSpec]:
    specs = []
    defaults = plan.get("defaults", {})
    for group in plan["groups"]:
        for w in group["workloads"]:
            for rep in range(group.get("reps", 1)):
                kw = {**defaults, **{k: v for k, v in group.items() if k not in ("workloads", "reps", "name")}}
                kw["seed"] = kw.get("seed", 11) + rep
                specs.append(RunSpec(workload=w, rep=rep, **kw))
    return specs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run a RansomGuard study plan")
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", help="run only workloads whose name contains this")
    ap.add_argument("--summarise-only", action="store_true")
    args = ap.parse_args(argv)
    plan_path = Path(args.plan)
    plan = json.loads(plan_path.read_text())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if plan.get("preregistration_sha256"):
        got = hashlib.sha256((REPO / plan["preregistration"]).read_bytes()).hexdigest()
        if got != plan["preregistration_sha256"]:
            print("pre-registration file changed since the plan was frozen: refusing to run", file=sys.stderr)
            return 2
    if not args.summarise_only:
        (out / "manifest.json").write_text(json.dumps(manifest(plan_path, plan), indent=2))
        specs = expand(plan)
        if args.only:
            specs = [s for s in specs if args.only in s.workload]
        done = {p.stem for p in (out / "results").glob("*.json")} if (out / "results").exists() else set()
        for i, spec in enumerate(specs, 1):
            if spec.run_name in done:
                continue
            t = time.time()
            try:
                res = run_one(spec, out)
                if spec.is_attack and res.get("workload_rc") == 3:
                    verdict = "INVALID: the emulator's guard refused to run (see workload_stderr)"
                elif spec.is_attack and spec.mode != "none":
                    verdict = "caught" if res.get("detected") else "MISSED"
                else:
                    verdict = "FALSE ALARM" if res.get("false_positive") else "ok"
            except Exception as exc:  # noqa: BLE001 - record and go on with the next run
                verdict = f"ERROR {type(exc).__name__}: {exc}"[:300]
                with open(out / "errors.log", "a") as f:
                    f.write(f"{spec.run_name}\t{verdict}\n")
            print(f"[{i}/{len(specs)}] {spec.run_name}: {verdict} ({time.time() - t:.1f} s)", flush=True)
    rows = metrics.load(out / "results")
    s = metrics.summarise(rows)
    (out / "summary.json").write_text(json.dumps(s, indent=2, default=str))
    (out / "summary.md").write_text(metrics.to_markdown(s))
    print(metrics.to_markdown(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
