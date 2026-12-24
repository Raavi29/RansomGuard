"""Score collected evidence against the emulator's ground truth.

Plain words
-----------
The emulator tells the host, on its own line, which process touched which file
and which key it used. So for every collection we can ask: did it hold the
truth? Yes/no items per run:

* cmdline    the attacker's full command line
* exe_hash   the SHA-256 of the program that ran
* open_files a process with its open file table and memory map
* memory     any copy of the attacker's process memory
* key        the escrowed file key, as 32 raw bytes, inside that memory
             (the hex copy that P3 and P7 pass to children in the environment
             is an artefact of our emulator and is reported apart)
and how many live processes were described, and for sealed packages also whether the list of touched files is right
(recall and precision against the ground truth).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path


def _files(gt: list[dict], kinds=("about_to", "about_to_modify")) -> list[tuple[int, int, str]]:
    return [(r["t"], r["pid"], base64.b64decode(r["path"]["raw"][4:]).decode()) for r in gt if r.get("kind") in kinds]


def done_times(gt: list[dict]) -> list[int]:
    """When each file was finished, in order."""
    return sorted(t for t, _p, _f in _files(gt, ("done",)))


def key_of(gt: list[dict]) -> bytes:
    return base64.b64decode(next(r["key_b64"] for r in gt if r.get("kind") == "key"))


def score_items(facts: dict[int, dict], mems: dict[int, bytes], gt: list[dict], profile: str) -> dict:
    key = key_of(gt)
    live = {p: f for p, f in facts.items() if not f.get("gone") and f.get("cmdline")}
    is_attacker = [p for p, f in live.items() if any(a["show"] == profile for a in f["cmdline"])]
    return {
        "cmdline": bool(is_attacker),
        "exe_hash": any(live[p].get("exe_sha256") for p in is_attacker),
        "open_files": any(live[p].get("fds") and live[p].get("maps", {}).get("show") for p in is_attacker),
        "memory": any(mems.get(p) for p in is_attacker),
        "key": any(key in m for m in mems.values()),
        "key_hex": any(key.hex().encode() in m.lower() for m in mems.values()),
        "procs": len(live),
    }


def score_package(pkg: Path, gt: list[dict], profile: str, data_root: str, t_frozen: int) -> dict:
    facts, mems = {}, {}
    for d in (pkg / "process").glob("*"):
        if (d / "facts.json").exists():
            facts[int(d.name)] = json.loads((d / "facts.json").read_text())
        if (d / "memory.bin").exists():
            mems[int(d.name)] = (d / "memory.bin").read_bytes()
    out = score_items(facts, mems, gt, profile)
    listed = set(json.loads((pkg / "files" / "hashes.json").read_text())["files"])
    norm = {_strip(p, profile) for p in listed}
    truth = {str(Path(p).relative_to(data_root)) for t, _pid, p in _files(gt) if t < t_frozen}
    done = {str(Path(p).relative_to(data_root)) for t, _pid, p in _files(gt, ("done",)) if t < t_frozen}
    note = {p for p in norm if p.endswith("README_RESTORE.txt")}
    out.update(files_done=len(done), files_done_listed=len(done & norm),
               files_listed=len(norm - note), files_listed_true=len((norm - note) & truth))
    return out


def _strip(rel: str, profile: str) -> str:
    return rel[: -len(".locked")] if rel.endswith(".locked") else rel


def score_samples(run_dir: Path, gt: list[dict], profile: str) -> list[dict]:
    out = []
    done = done_times(gt)
    for d in sorted(run_dir.glob("study-samples/*")):
        if not (d / "sample.json").exists():
            continue
        rec = json.loads((d / "sample.json").read_text())
        facts = {int(p.stem): json.loads(p.read_text()) for p in d.glob("*.json") if p.stem.isdigit()}
        mems = {int(p.stem): p.read_bytes() for p in d.glob("*.mem")}
        rec.update(score_items(facts, mems, gt, profile))
        rec["encrypted_during_collection"] = sum(1 for t in done if rec["t_start"] <= t <= rec["t_end"])
        rec["encrypted_after_alert"] = sum(1 for t in done if t > rec["t_alert"])
        rec["attack_left_s"] = round((done[-1] - rec["t_alert"]) / 1e9, 3) if done else None
        rec["collect_s"] = round((rec["t_end"] - rec["t_start"]) / 1e9, 4)
        rec.pop("alive", None)
        out.append(rec)
    return out
