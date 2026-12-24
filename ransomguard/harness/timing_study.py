"""When is the evidence still there? Freeze first, collect live, or kill first.

    sudo python -m ransomguard.harness.timing_study --plan plans/icdf2c-timing.json --out results/icdf2c/timing

Plain words
-----------
Every attack profile is run three times over with the same sensor, detector
and collector. Only the response differs (see ``timing_agent.py``). Each run
gives one JSON file with what the collection held, scored against the
emulator's ground truth. ``--shard 0/2`` and ``--shard 1/2`` split the plan
over two processes.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

from ransomguard.harness import evidence_score as es
from ransomguard.harness.lab import RunSpec, run_one
from ransomguard.harness.matrix import manifest
from ransomguard.host.groundtruth import read_groundtruth

ARMS = ("freeze", "live", "kill")


def one(workload: str, emulator: str, arm: str, rep: int, plan: dict, scratch: Path) -> dict:
    cap = plan["memory_cap_bytes"]
    spec = RunSpec(workload, rep=rep, seed=plan["seed"] + rep, emulator=emulator, canaries=False,
                   n_files=plan["n_files"], delay=plan["delay"], thresholds=plan.get("thresholds", {}),
                   mode="respond" if arm == "freeze" else "watch",
                   responder={"memory_dump": True, "memory_cap_bytes": cap},
                   settle_s=1.0, max_files=plan.get("max_files", {}).get(workload),
                   agent_module="ransomguard.respond.agent" if arm == "freeze" else "ransomguard.harness.timing_agent")
    os.environ["RG_ARM"] = arm
    res = run_one(spec, scratch)
    run, gt = res["run"], read_groundtruth(scratch / "host", res["run"])
    out = {"run": run, "workload": workload, "emulator": emulator, "arm": arm, "rep": rep,
           "detected": res["detected"], "attacked_files": res["files_attacked_total"], "encrypted_total": len(es.done_times(gt)),
           "attack_s": round((max(r["t"] for r in gt) - min(r["t"] for r in gt)) / 1e9, 3)}
    if arm == "freeze":
        chain = [json.loads(x) for x in (scratch / "host" / "runs" / run / "chain.jsonl").read_bytes().splitlines()]
        fz = [e["body"] for e in chain if e["kind"] == "freeze"]
        t_alert = min((e["body"]["t"] for e in chain if e["kind"] == "decision"), default=None)
        done = es.done_times(gt)
        out["encrypted_after_alert"] = sum(1 for t in done if t_alert is not None and t > t_alert)
        out.update(timing=res["response_timing"], verified=res["evidence_verified"], recovered=res["recovered_all"])
        pk = [p["pkg"] for p in res["packages"]]
        if pk and fz:
            rdir = scratch / "host" / "runs" / run
            data_root = json.loads((rdir / "meta.json").read_text())
            root = _find(data_root, "data")
            out["sample"] = es.score_package(rdir / "packages" / pk[0], gt, workload, root, fz[-1]["t_frozen"])
    else:
        out["samples"] = es.score_samples(scratch / "vm-state" / "agent" / "runs" / run, gt, workload)
    return out


def _find(obj, key):
    if isinstance(obj, dict):
        if isinstance(obj.get(key), str):
            return obj[key]
        for v in obj.values():
            r = _find(v, key)
            if r:
                return r
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--shard", default="0/1")
    args = ap.parse_args(argv)
    plan = json.loads(Path(args.plan).read_text())
    out = Path(args.out)
    (out / "runs").mkdir(parents=True, exist_ok=True)
    i, n = map(int, args.shard.split("/"))
    if i == 0:
        (out / "manifest.json").write_text(json.dumps(manifest(Path(args.plan), plan), indent=2))
    jobs = [(w, e, a, r) for r in range(plan["reps"]) for w in plan["workloads"] for e in plan["emulators"] for a in ARMS]
    for w, e, a, r in jobs[i::n]:
        f = out / "runs" / f"{w}-{e}-{a}-r{r}.json"
        if f.exists():
            continue
        scratch = Path(plan["scratch"]) / f"shard{i}"
        shutil.rmtree(scratch, ignore_errors=True)
        t = time.time()
        try:
            res = one(w, e, a, r, plan, scratch)
            f.write_text(json.dumps(res, indent=1, sort_keys=True))
            print(f.stem, "ok" if res["detected"] else "NOT DETECTED", f"{time.time() - t:.1f} s", flush=True)
        except Exception as exc:  # noqa: BLE001 - record and go on
            print(f.stem, "ERROR", type(exc).__name__, str(exc)[:200], flush=True)
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
