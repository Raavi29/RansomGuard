"""Read Wazuh alerts and score Wazuh as the comparison baseline.

Plain words
-----------
Wazuh writes one JSON alert per line to ``/var/ossec/logs/alerts/alerts.json``
on the manager. This module reads those lines, keeps the file-integrity ones
for /data, and works out the same numbers RansomGuard reports: did it raise
an alarm, how long after the first damaging write, how many files were hit
before that, and which process it named (whodata).

Field names differ between Wazuh versions (4.x: ``syscheck.audit.process.*``;
5.x: Wazuh Common Schema ``process.*``), so every field is looked up under
both spellings and the result says which one matched.

Also shown here (``tamper_demo``): ``alerts.json`` is a plain text file with
no hash chain or signature, so an edited or deleted line cannot be detected
from the file alone. That is the contrast with RansomGuard's sealed chain;
the lab run checks whether the installed version adds any integrity
protection (not stated in the pages read).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

FIM_RULES = {"550": "modified", "553": "deleted", "554": "added"}
TUNED_RULES = {"100600", "100601", "100602"}
PATHS = {
    "path": ["syscheck.path", "file.path"],
    "event": ["syscheck.event", "event.type"],
    "process_name": ["syscheck.audit.process.name", "process.name", "data.process.name"],
    "process_id": ["syscheck.audit.process.id", "process.pid", "data.process.pid"],
    "process_ppid": ["syscheck.audit.process.ppid", "process.parent.pid"],
    "user": ["syscheck.audit.user.name", "user.name"],
}


def _get(d: dict, dotted: str):
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def normalise(alert: dict) -> dict:
    out = {"rule_id": str(_get(alert, "rule.id")), "level": _get(alert, "rule.level"),
           "timestamp": alert.get("timestamp") or _get(alert, "@timestamp"), "matched": {}}
    for key, paths in PATHS.items():
        for p in paths:
            v = _get(alert, p)
            if v is not None:
                out[key] = v
                out["matched"][key] = p
                break
    return out


def read_alerts(path: str | Path, data_root: str = "/data") -> list[dict]:
    out = []
    for line in Path(path).read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            a = normalise(json.loads(line))
        except ValueError:
            continue
        if a["rule_id"] in FIM_RULES or a["rule_id"] in TUNED_RULES:
            if a["rule_id"] in TUNED_RULES or str(a.get("path", "")).startswith(data_root):
                out.append(a)
    return out


def _epoch(ts: str) -> float:
    return datetime.strptime(ts.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def score(alerts: list[dict], first_damage_epoch: float, damage_times: list[float]) -> dict:
    """Wazuh's numbers for one run (times on the manager's clock, epoch seconds)."""
    tuned = [a for a in alerts if a["rule_id"] in TUNED_RULES]
    fim = [a for a in alerts if a["rule_id"] in FIM_RULES]
    first_tuned = min((_epoch(a["timestamp"]) for a in tuned), default=None)
    first_fim = min((_epoch(a["timestamp"]) for a in fim), default=None)
    return {
        "fim_alerts": len(fim),
        "tuned_alarm": first_tuned is not None,
        "tuned_latency_s": round(first_tuned - first_damage_epoch, 3) if first_tuned else None,
        "first_fim_latency_s": round(first_fim - first_damage_epoch, 3) if first_fim else None,
        "files_before_tuned_alarm": sum(1 for t in damage_times if first_tuned is None or t < first_tuned),
        "named_process": sorted({str(a.get("process_name")) for a in fim if a.get("process_name")})[:5],
        "field_spelling": sorted({p for a in alerts for p in a["matched"].values()}),
    }


def tamper_demo(path: str | Path) -> dict:
    """Delete one alert line and show that nothing in the file reveals it."""
    lines = Path(path).read_text().splitlines()
    if len(lines) < 2:
        return {"possible": False}
    edited = lines[:1] + lines[2:]
    still_parses = all(json.loads(x) is not None for x in edited if x.strip())
    return {"possible": True, "lines_before": len(lines), "lines_after": len(edited), "detectable_from_file": not still_parses}
