"""Turn per-run results into the paper's numbers, with 95% bootstrap intervals (M8).

Plain words
-----------
Every number comes from the host's records and the emulator's ground truth,
one JSON file per run. A *bootstrap interval* answers "how sure are we?":
we re-draw the runs at random (with replacement) 2,000 times, recompute the
number each time, and report the middle 95% of those results. With few runs
the interval is wide, and that is the honest answer.

Numbers (names as in the plan, RQ1-RQ4):

* attacks caught         share of attack runs where the primary detector
                         confirmed the attack family (per profile and overall)
* false alarm rate       share of benign runs with any CONFIRMED decision
* detection latency      first damaging write (ground truth) to CONFIRMED
* exposure               files the attack touched before the final freeze
* evidence verified      share of packages the separate verifier passes
* full recovery          share of attack runs where every baseline file is
                         back to its baseline hash
* response time          freeze to seal, seal to receipt, freeze to contain
* overhead               benign job time and CPU with vs without the agent
* shadow detectors       the same "caught"/"false alarm" numbers for the
                         entropy-only baseline and the ML model (watch runs)
"""

from __future__ import annotations

import json
import random
import statistics
from collections import defaultdict
from pathlib import Path


def boot_ci(values: list[float], stat=statistics.mean, n: int = 2000, seed: int = 7) -> tuple:
    vals = [v for v in values if v is not None]
    if not vals:
        return (None, None, None)
    rnd = random.Random(seed)
    point = stat(vals)
    if len(vals) == 1:
        return (point, None, None)
    sims = sorted(stat([rnd.choice(vals) for _ in vals]) for _ in range(n))
    return (point, sims[int(0.025 * n)], sims[int(0.975 * n) - 1])


def _fmt(ci, pct=False, digits=3) -> str:
    p, lo, hi = ci
    if p is None:
        return "n/a"
    f = (lambda x: f"{100 * x:.0f}%") if pct else (lambda x: f"{x:.{digits}f}")
    return f"{f(p)} [{f(lo)}, {f(hi)}]" if lo is not None else f"{f(p)} (one run)"


def load(results_dir: str | Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(Path(results_dir).glob("*.json"))]


def summarise(rows: list[dict]) -> dict:
    invalid = [r["run"] for r in rows if r["label"] == "attack" and r.get("workload_rc") == 3]
    rows = [r for r in rows if r["run"] not in invalid]  # guard refusals are not attacks: leave them out, report them
    out: dict = {"runs": len(rows), "invalid_runs_left_out": invalid}
    resp = [r for r in rows if r["spec"]["mode"] == "respond"]
    watch = [r for r in rows if r["spec"]["mode"] == "watch"]
    none = [r for r in rows if r["spec"]["mode"] == "none"]
    atk = [r for r in resp if r["label"] == "attack"]
    ben = [r for r in resp if r["label"] == "benign"]

    def b(x):
        return 1.0 if x else 0.0

    out["respond"] = {
        "attack_runs": len(atk),
        "benign_runs": len(ben),
        "attacks_caught": boot_ci([b(r["detected"]) for r in atk]),
        "false_alarm_rate": boot_ci([b(r["false_positive"]) for r in ben]),
        "benign_paused_runs": sum(1 for r in ben if r.get("thaws")),
        "detection_latency_s_median": boot_ci([r["detection_latency_s"] for r in atk], statistics.median),
        "first_freeze_latency_s_median": boot_ci([r["freeze_latency_s"] for r in atk], statistics.median),
        "files_before_final_freeze_median": boot_ci([r["files_touched_before_freeze"] for r in atk], statistics.median),
        "evidence_verified": boot_ci([b(r["evidence_verified"]) for r in atk]),
        "order_ok": boot_ci([b(not r["order_findings"]) for r in atk]),
        "full_recovery": boot_ci([b(r["recovered_all"]) for r in atk]),
        "freeze_to_seal_s_median": boot_ci([r["response_timing"].get("freeze_to_seal_s") for r in atk], statistics.median),
        "seal_to_receipt_s_median": boot_ci([r["response_timing"].get("seal_to_receipt_s") for r in atk], statistics.median),
        "freeze_to_contain_s_median": boot_ci([r["response_timing"].get("detect_to_contain_s") for r in atk], statistics.median),
        "lost_events_runs": sum(1 for r in rows if r.get("lost_events")),
    }
    per = defaultdict(list)
    for r in atk:
        per[(r["spec"]["workload"], r["spec"]["emulator"])].append(r)
    out["per_profile"] = {
        f"{w}/{e}": {"runs": len(v), "caught": sum(1 for r in v if r["detected"]),
                     "latency_s": [r["detection_latency_s"] for r in v],
                     "files_before_freeze": [r["files_touched_before_freeze"] for r in v],
                     "recovered": sum(1 for r in v if r["recovered_all"]),
                     "verified": sum(1 for r in v if r["evidence_verified"])}
        for (w, e), v in sorted(per.items())
    }
    perb = defaultdict(list)
    for r in ben:
        perb[r["spec"]["workload"]].append(r)
    out["per_benign"] = {w: {"runs": len(v), "false_alarms": sum(1 for r in v if r["false_positive"]),
                             "paused": sum(1 for r in v if r.get("thaws")),
                             "entropy_only_fired": sum(1 for r in v if "entropy-only" in r.get("shadow", {}))}
                         for w, v in sorted(perb.items())}
    # shadow comparison on watch runs (no response, every detector sees the whole run)
    wa = [r for r in watch if r["label"] == "attack"]
    wb = [r for r in watch + ben if r["label"] == "benign"]
    comp = {}
    for det in ("rules-v1", "entropy-only", "ml-rf-v1"):
        if det == "rules-v1":
            caught = [b(r["detected"]) for r in wa]
            lat = [r["detection_latency_s"] for r in wa]
            fa = [b(r["false_positive"]) for r in wb]
        else:
            caught = [b(r.get("shadow", {}).get(det, {}).get("family_match")) for r in wa]
            lat = [r.get("shadow", {}).get(det, {}).get("latency_s") for r in wa]
            fa = [b(det in r.get("shadow", {})) for r in wb]
        comp[det] = {"attacks_caught": boot_ci(caught), "latency_s_median": boot_ci(lat, statistics.median),
                     "false_alarm_rate": boot_ci(fa)}
    out["detector_comparison_watch"] = {"attack_runs": len(wa), "benign_runs": len(wb), **comp}
    # overhead: benign job time with the agent (respond) vs without (none)
    ov = {}
    for w in sorted({r["spec"]["workload"] for r in none if r["label"] == "benign"}):
        base = [r["workload_s"] for r in none if r["spec"]["workload"] == w]
        withr = [r["workload_s"] for r in ben if r["spec"]["workload"] == w and not r["false_positive"]]
        if base and withr:
            ov[w] = {"without_s": round(statistics.median(base), 3), "with_s": round(statistics.median(withr), 3),
                     "slowdown_pct": round(100 * (statistics.median(withr) / statistics.median(base) - 1), 1)}
    out["overhead"] = ov
    return out


def to_markdown(s: dict) -> str:
    r = s["respond"]
    lines = [
        f"# Results ({s['runs']} runs)", "",
        "Numbers with [low, high] are 95% bootstrap intervals over runs.", "",
        "## Respond mode (rules detector acts)", "",
        "| Measure | Value |", "|---|---|",
        f"| Attack runs / benign runs | {r['attack_runs']} / {r['benign_runs']} |",
        f"| Attacks caught | {_fmt(r['attacks_caught'], pct=True)} |",
        f"| False alarm rate (benign runs with a CONFIRMED alarm) | {_fmt(r['false_alarm_rate'], pct=True)} |",
        f"| Benign runs paused and released (graduated freeze) | {r['benign_paused_runs']} |",
        f"| Detection latency, median s | {_fmt(r['detection_latency_s_median'])} |",
        f"| First freeze latency, median s | {_fmt(r['first_freeze_latency_s_median'])} |",
        f"| Files touched before the final freeze, median | {_fmt(r['files_before_final_freeze_median'], digits=1)} |",
        f"| Evidence packages that pass the separate verifier | {_fmt(r['evidence_verified'], pct=True)} |",
        f"| Response order correct (seal before contain) | {_fmt(r['order_ok'], pct=True)} |",
        f"| Full recovery (all baseline files back) | {_fmt(r['full_recovery'], pct=True)} |",
        f"| Freeze to seal, median s | {_fmt(r['freeze_to_seal_s_median'], digits=4)} |",
        f"| Seal to receipt, median s | {_fmt(r['seal_to_receipt_s_median'], digits=4)} |",
        f"| Freeze to contain, median s | {_fmt(r['freeze_to_contain_s_median'], digits=4)} |",
        f"| Runs where the sensor lost events | {r['lost_events_runs']} |",
        "", "## Per attack profile", "",
        "| Profile/emulator | Runs | Caught | Latency s | Files before freeze | Recovered | Verified |", "|---|---|---|---|---|---|---|",
    ]
    for k, v in s["per_profile"].items():
        lat = ", ".join(f"{x:.2f}" if x is not None else "-" for x in v["latency_s"])
        fb = ", ".join(str(x) for x in v["files_before_freeze"])
        lines.append(f"| {k} | {v['runs']} | {v['caught']} | {lat} | {fb} | {v['recovered']} | {v['verified']} |")
    lines += ["", "## Per benign workload", "", "| Workload | Runs | False alarms | Paused | Entropy-only fired |",
              "|---|---|---|---|---|"]
    for k, v in s["per_benign"].items():
        lines.append(f"| {k} | {v['runs']} | {v['false_alarms']} | {v['paused']} | {v['entropy_only_fired']} |")
    c = s["detector_comparison_watch"]
    lines += ["", f"## Detectors compared in watch mode ({c['attack_runs']} attack runs, {c['benign_runs']} benign runs)", "",
              "| Detector | Attacks caught | Latency, median s | False alarm rate |", "|---|---|---|---|"]
    for det in ("rules-v1", "entropy-only", "ml-rf-v1"):
        d = c[det]
        lines.append(f"| {det} | {_fmt(d['attacks_caught'], pct=True)} | {_fmt(d['latency_s_median'])} | "
                     f"{_fmt(d['false_alarm_rate'], pct=True)} |")
    if s["overhead"]:
        lines += ["", "## Overhead (benign job time, median)", "", "| Workload | Without agent s | With agent s | Slowdown |",
                  "|---|---|---|---|"]
        for k, v in s["overhead"].items():
            lines.append(f"| {k} | {v['without_s']} | {v['with_s']} | {v['slowdown_pct']}% |")
    return "\n".join(lines) + "\n"
