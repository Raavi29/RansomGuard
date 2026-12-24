"""ML detector (AI step A1, measured second contribution; loopholes V2, L4).

Plain words
-----------
Instead of hand-set weights, a model learns from labelled runs which family
scorecards look like ransomware. Two models:

* a random forest (supervised): learns from runs we labelled "attack" or
  "benign" using the emulator's ground truth;
* an Isolation Forest (unsupervised): learns only what benign families look
  like and flags anything unusual.

The most common mistake in ML security papers is *leakage*: testing on data
that is too similar to the training data. So the split is by run AND by
profile: train on P1 to P3 and some benign jobs, test on P4 to P11 and the
other benign jobs. ``check_no_leak`` fails loudly if any run or profile is on
both sides.

The trained model file is hashed. The agent loads it read-only and refuses it
if the hash changed. The hash goes into every decision record.
"""

from __future__ import annotations

import hashlib
import json
import os
import pickle
from dataclasses import dataclass
from pathlib import Path

FEATURES = [
    "damaged_short", "replaced_short", "rename_ext_short", "damaged_long", "replaced_long", "rename_ext_long",
    "damaged_total", "replaced_total", "dirs", "exts", "files_touched", "lost_events_short", "canary",
]


def vector(scores: dict) -> list[float]:
    return [float(scores.get(k, 0)) for k in FEATURES]


@dataclass
class Sample:
    run: str
    profile: str  # attack profile name or benign workload name
    label: int  # 1 attack, 0 benign
    x: list[float]


class LeakError(AssertionError):
    pass


def check_no_leak(train: list[Sample], test: list[Sample]) -> None:
    runs = {s.run for s in train} & {s.run for s in test}
    profs = {s.profile for s in train} & {s.profile for s in test}
    if runs:
        raise LeakError(f"runs on both sides: {sorted(runs)[:5]}")
    if profs:
        raise LeakError(f"profiles on both sides: {sorted(profs)[:5]}")


def split(samples: list[Sample], train_profiles: set[str]) -> tuple[list[Sample], list[Sample]]:
    train = [s for s in samples if s.profile in train_profiles]
    test = [s for s in samples if s.profile not in train_profiles]
    check_no_leak(train, test)
    return train, test


def train(train_set: list[Sample], seed: int = 93) -> dict:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier

    X = [s.x for s in train_set]
    y = [s.label for s in train_set]
    rf = RandomForestClassifier(n_estimators=200, random_state=seed, class_weight="balanced", min_samples_leaf=2)
    rf.fit(X, y)
    benign = [s.x for s in train_set if s.label == 0] or X
    iso = IsolationForest(n_estimators=200, random_state=seed, contamination="auto")
    iso.fit(benign)
    return {"rf": rf, "iso": iso, "features": FEATURES, "seed": seed,
            "train_runs": sorted({s.run for s in train_set}), "train_profiles": sorted({s.profile for s in train_set})}


def evaluate(model: dict, test_set: list[Sample]) -> dict:
    if not test_set:
        return {}
    X = [s.x for s in test_set]
    y = [s.label for s in test_set]
    rf_pred = list(model["rf"].predict(X))
    iso_pred = [1 if v == -1 else 0 for v in model["iso"].predict(X)]

    def stats(pred):
        tp = sum(1 for a, b in zip(pred, y) if a == 1 and b == 1)
        fp = sum(1 for a, b in zip(pred, y) if a == 1 and b == 0)
        fn = sum(1 for a, b in zip(pred, y) if a == 0 and b == 1)
        tn = sum(1 for a, b in zip(pred, y) if a == 0 and b == 0)
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None}

    return {"random_forest": stats(rf_pred), "isolation_forest": stats(iso_pred), "n": len(y)}


def save(model: dict, path: str | os.PathLike) -> str:
    data = pickle.dumps(model)
    Path(path).write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    Path(str(path) + ".sha256").write_text(digest + "\n")
    os.chmod(path, 0o444)
    return digest


class MLDetector:
    """Loads a model read-only, checks its hash, scores family scorecards."""

    name = "ml-rf-v1"

    def __init__(self, path: str | os.PathLike, expected_sha256: str | None = None, threshold: float = 0.5):
        data = Path(path).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        want = expected_sha256 or Path(str(path) + ".sha256").read_text().strip()
        if digest != want:
            raise RuntimeError("model file hash changed: refusing to load it")
        self.model = pickle.loads(data)  # noqa: S301 - our own file, hash-checked above
        self.sha256 = digest
        self.threshold = threshold

    def score(self, scores: dict) -> dict:
        x = [vector(scores)]
        p = float(self.model["rf"].predict_proba(x)[0][1]) if len(self.model["rf"].classes_) > 1 else 0.0
        anomaly = float(-self.model["iso"].score_samples(x)[0])
        return {"p_attack": round(p, 4), "anomaly": round(anomaly, 4), "model_sha256": self.sha256,
                "alert": p >= self.threshold}


def samples_from_jsonl(path: str | os.PathLike) -> list[Sample]:
    out = []
    for line in Path(path).read_text().splitlines():
        if line.strip():
            d = json.loads(line)
            out.append(Sample(d["run"], d["profile"], int(d["label"]), d["x"]))
    return out
