"""Pick the rule thresholds on the training runs only, then freeze them.

    sudo python -m ransomguard.harness.tune --record 0/3 --scratch DIR   # shards may run side by side
    python -m ransomguard.harness.tune --decide --scratch DIR --out results/icdf2c/tuning.json

Plain words
-----------
Training set: attack profiles P1 to P3 and the benign jobs in ``TRAIN_BENIGN``.
Every job runs once per seed in watch mode, so nothing is frozen. We then read
back the scorecards and note the highest short-window and long-window score
each benign job ever reached.

The rule was written down before looking at any test run: an alarm level is
the larger of (a) a floor and (b) 1.5 times the highest benign training score
(CONFIRMED scaled by the same ratio as the floors), rounded up. Floors: SUSPICIOUS 3, CONFIRMED 8 (short window); 6 and 15 (long).
The remaining benign jobs and profiles P4 to P11 are never used here.
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
import sys
from pathlib import Path

from ransomguard.harness.lab import RunSpec, run_one

TRAIN_ATTACKS = ["P1", "P2", "P3"]
TRAIN_BENIGN = ["tar_gzip", "gzip_r", "gpg_many", "encrypted_backup", "git", "doc_editor"]
SEEDS = [501, 502]
FLOORS = {"suspicious_short": 3.0, "confirmed_short": 8.0, "suspicious_long": 6.0, "confirmed_long": 15.0}


def jobs():
    for s in SEEDS:
        for w in TRAIN_ATTACKS:
            for e in ("py", "c"):
                yield w, e, s
        for w in TRAIN_BENIGN:
            yield w, "py", s


def peaks(chain_file: Path) -> dict:
    """Highest scores of any family. Scorecards are written every second and with every decision."""
    hi = {"short": 0.0, "long": 0.0}
    for line in chain_file.read_bytes().splitlines():
        e = json.loads(line)
        if e["kind"] in ("family_scores", "decision"):
            for k in hi:
                hi[k] = max(hi[k], e["body"]["scores"][k])
    return hi


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--record")
    ap.add_argument("--decide", action="store_true")
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    scratch = Path(args.scratch)
    if args.record:
        i, n = map(int, args.record.split("/"))
        for w, e, s in list(jobs())[i::n]:
            d = scratch / f"tmp{i}"
            shutil.rmtree(d, ignore_errors=True)
            res = run_one(RunSpec(w, emulator=e, seed=s, canaries=False, mode="watch", n_files=80), d)
            rec = {"workload": w, "emulator": e, "seed": s, "label": res["label"], "rc": res["workload_rc"],
                   "detected": res.get("detected"), "false_positive": res.get("false_positive"),
                   **peaks(d / "host" / "runs" / res["run"] / "chain.jsonl")}
            (scratch / f"{w}-{e}-{s}.json").write_text(json.dumps(rec))
            print(rec, flush=True)
            shutil.rmtree(d, ignore_errors=True)
    if args.decide:
        rows = [json.loads(p.read_text()) for p in sorted(scratch.glob("*.json"))]
        ben = [r for r in rows if r["label"] == "benign"]
        top = {k: max(r[k] for r in ben) for k in ("short", "long")}
        th = {}
        for name, floor in FLOORS.items():
            level, window = name.split("_")
            scale = 1.5 if level == "suspicious" else 1.5 * floor / FLOORS["suspicious_" + window]
            th[name] = float(max(floor, math.ceil(scale * top[window])))
        out = {"thresholds": th, "highest_benign_training_score": top, "runs": rows,
               "train_attacks": TRAIN_ATTACKS, "train_benign": TRAIN_BENIGN, "seeds": SEEDS, "floors": FLOORS}
        Path(args.out).write_text(json.dumps(out, indent=1))
        print(json.dumps({k: out[k] for k in ("thresholds", "highest_benign_training_score")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
