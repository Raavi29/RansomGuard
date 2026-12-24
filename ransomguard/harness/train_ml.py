"""Train and test the ML shadow detector on a finished plan's samples.

    python -m ransomguard.harness.train_ml --samples lab-runs/container-pilot/ml-samples.jsonl \
        --out results/container-pilot/ml --model-out lab-runs/container-pilot/ml-model.pkl

Plain words
-----------
Each run writes family scorecards with a label (attack or benign) taken from
the emulator's ground truth, never from the detector. This script splits them
by PROFILE: the model learns from the training profiles (P1-P3 and half of
the benign workloads) and is tested only on profiles it has never seen
(P4-P11 and the other benign workloads). ``check_no_leak`` stops the script if
any run or profile ends up on both sides.

Output: ``eval.json`` (precision and recall for the random forest and the
isolation forest, sample counts, the split, the model hash) and
``eval.md``. The model file itself (a pickle) is written to ``--model-out``,
with its SHA-256 next to it, and is kept out of git.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from ransomguard.detect import ml

TRAIN_DEFAULT = ["P1", "P2", "P3", "tar_gzip", "gzip_r", "zip", "git", "sqlite_bulk"]


def run(samples_path: str, out_dir: str, model_out: str, train_profiles: list[str], seed: int = 93) -> dict:
    samples = ml.samples_from_jsonl(samples_path)
    train_set, test_set = ml.split(samples, set(train_profiles))
    if len({s.label for s in train_set}) < 2:
        raise SystemExit("training set needs both attack and benign samples")
    model = ml.train(train_set, seed=seed)
    Path(model_out).parent.mkdir(parents=True, exist_ok=True)
    if Path(model_out).exists():
        Path(model_out).chmod(0o644)
    digest = ml.save(model, model_out)
    ev = ml.evaluate(model, test_set)
    res = {
        "what": "ML shadow detector, trained and tested on DIFFERENT profiles (no run or profile on both sides)",
        "samples": len(samples),
        "train": {"n": len(train_set), "profiles": sorted({s.profile for s in train_set}),
                  "labels": dict(Counter(s.label for s in train_set))},
        "test": {"n": len(test_set), "profiles": sorted({s.profile for s in test_set}),
                 "labels": dict(Counter(s.label for s in test_set))},
        "seed": seed,
        "model_sha256": digest,
        "features": ml.FEATURES,
        "results": ev,
    }
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "eval.json").write_text(json.dumps(res, indent=2))
    (out / "eval.md").write_text(to_markdown(res))
    return res


def to_markdown(r: dict) -> str:
    def row(name, s):
        f = lambda v: "n/a" if v is None else f"{v:.2f}"  # noqa: E731
        return f"| {name} | {s['tp']} | {s['fp']} | {s['fn']} | {s['tn']} | {f(s['precision'])} | {f(s['recall'])} |"

    ev = r["results"]
    lines = [
        "# ML shadow detector: held-out profiles", "",
        f"Samples: {r['samples']} family scorecards. Train: {r['train']['n']} "
        f"({', '.join(r['train']['profiles'])}). Test: {r['test']['n']} ({', '.join(r['test']['profiles'])}).", "",
        "Labels come from the emulator's ground truth. Each sample is a family's LAST scorecard in its run (after "
        "the freeze in respond mode), so this tests whether the features separate attack from benign families, "
        "not how early the model would fire. Counts are scorecards, not runs. Pilot scale only: not a study result.", "",
        "| model | TP | FP | FN | TN | precision | recall |", "|---|---|---|---|---|---|---|",
    ]
    if ev:
        lines += [row("random forest", ev["random_forest"]), row("isolation forest (benign-only)", ev["isolation_forest"])]
    lines += ["", f"Model SHA-256: `{r['model_sha256']}`", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Train/test the ML shadow detector with a profile-disjoint split")
    ap.add_argument("--samples", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model-out", required=True)
    ap.add_argument("--train-profiles", default=",".join(TRAIN_DEFAULT))
    ap.add_argument("--seed", type=int, default=93)
    a = ap.parse_args(argv)
    res = run(a.samples, a.out, a.model_out, [p for p in a.train_profiles.split(",") if p], a.seed)
    print(json.dumps({k: res[k] for k in ("samples", "train", "test", "model_sha256", "results")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
