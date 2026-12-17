"""The VM agent: sensor + detectors + chain + responder in one process.

Plain words
-----------
This is the program that runs inside the victim VM during a lab run.

* It gets the run key from its standard input (from the host), so the key is
  never written to the VM's disk (K1, K2).
* It moves itself into RansomGuard's own cgroup, so the sensor ignores what
  RansomGuard itself does (restores, snapshots, hashing).
* It writes every sensor event into the hash chain and ships the chain to the
  host continuously, with a heartbeat every second (the host raises an alarm
  if the VM goes silent, T6).
* The rule detector is the one that acts (primary). The entropy-only baseline
  and the ML model run beside it in "shadow" mode: their decisions are
  recorded but never acted on, so all three can be compared on the same runs.
* Every second it records each active family's scorecard ("family_scores")
  so ML training data comes from the same runs.
* It takes a periodic snapshot of /data on a timer.

Control: after the credentials line, the host (or the harness) may send
``stop``, ``anchor <pid>`` or ``mark <json>`` lines on stdin. End of input
also stops the agent.

Run:  python -m ransomguard.respond.agent --config agent.json  < creds-pipe
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import queue
import signal
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ransomguard import __version__
from ransomguard.chain.chain import ChainWriter
from ransomguard.chain.shipper import HttpLink, Shipper
from ransomguard.common import cgroups
from ransomguard.common.clock import boot_id
from ransomguard.detect.ml import MLDetector
from ransomguard.detect.rules import EntropyOnlyDetector, RuleDetector, Thresholds
from ransomguard.host.keys import RunCredentials
from ransomguard.respond.freezer import Freezer
from ransomguard.respond.responder import Responder, ResponderConfig
from ransomguard.respond.snapshot import SnapshotManager
from ransomguard.sensor.events import Event, FamilyTracker


@dataclass
class AgentConfig:
    host_url: str = "http://127.0.0.1:8765"
    data_root: str = "/data"
    state_dir: str = "/var/lib/ransomguard"
    snap_dir: str = "/var/lib/ransomguard/snapshots"
    baseline: str = ""  # path to baseline manifest JSON (made before the run)
    canaries: str = ""  # path to canary list JSON (kept outside /data)
    snapshot_interval_s: float = 30.0
    heartbeat_s: float = 1.0
    sensor: str = "ebpf"
    ml_model: str = ""
    ml_sha256: str = ""
    entropy_only_n: int = 10
    thresholds: dict = field(default_factory=dict)
    responder: dict = field(default_factory=dict)
    log_process_events: bool = True
    host_key_fpr: str = ""

    @classmethod
    def load(cls, path: str | os.PathLike) -> "AgentConfig":
        data = json.loads(Path(path).read_text())
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


def _sha256_path(p: str) -> str | None:
    if not p or not os.path.exists(p):
        return None
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class Agent:
    def __init__(self, cfg: AgentConfig, creds: RunCredentials, sensor_factory=None):
        self.cfg = cfg
        self.creds = creds
        self.state = Path(cfg.state_dir)
        self.state.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state, 0o700)
        self.run_dir = self.state / "runs" / creds.run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.baseline = json.loads(Path(cfg.baseline).read_text()) if cfg.baseline else {"root": cfg.data_root, "files": {}}
        self.canaries = set(json.loads(Path(cfg.canaries).read_text())) if cfg.canaries else set()
        self.link = HttpLink(cfg.host_url)
        self.shipper = Shipper(self.link, creds.run_id, self.run_dir / "spool", interval=0.1)
        self.chain = ChainWriter(creds.run_id, creds.key0, creds.nonce, self.run_dir / "chain-cache.jsonl",
                                 on_entry=self.shipper.offer)
        self.families = FamilyTracker()
        self.rules = RuleDetector(self.baseline, self.canaries, Thresholds(**cfg.thresholds), cfg.data_root)
        self.entropy_only = EntropyOnlyDetector(n=cfg.entropy_only_n)
        self.ml = MLDetector(cfg.ml_model, cfg.ml_sha256) if cfg.ml_model else None
        self.shadow: dict[int, list[dict]] = {}
        self.snaps = SnapshotManager(cfg.data_root, cfg.snap_dir)
        self.freezer = Freezer()
        rcfg = ResponderConfig(**cfg.responder)
        self.responder = Responder(
            self.chain, self.shipper, self.link, self.rules, self.families, self.freezer, self.snaps,
            self.run_dir, self.state / "quarantine" / creds.run_id, self.baseline, cfg.data_root, rcfg,
            shadow_decisions=lambda fam: self.shadow.get(fam, []),
            model_info={"ml_sha256": self.ml.sha256 if self.ml else None, "rules": RuleDetector.name},
            on_decision=self._record_decision,
        )
        self.events: queue.Queue = queue.Queue(maxsize=200000)
        self.dropped = 0
        self.sensor_factory = sensor_factory
        self.sensor = None
        self._stop = threading.Event()
        self._dirty: set[int] = set()
        self._ml_fired: set[int] = set()
        self.decisions: list[dict] = []

    # ------------------------------------------------------------- startup
    def _enter_own_cgroup(self) -> int:
        if not cgroups.available():
            return 0
        g = cgroups.own_group()
        cgroups.move(os.getpid(), g)
        return cgroups.cgroup_id(g)

    def start(self) -> None:
        own_id = self._enter_own_cgroup()
        self.shipper.start()
        base = self.snaps.take("base-0", kind="periodic")
        self.chain.append("run_start", {
            "agent": "ransomguard-agent", "version": __version__, "boot_id": boot_id(),
            "kernel": platform.release(), "config": asdict(self.cfg),
            "baseline_sha256": _sha256_path(self.cfg.baseline), "baseline_files": len(self.baseline["files"]),
            "canaries_sha256": _sha256_path(self.cfg.canaries), "canaries": len(self.canaries),
            "thresholds": asdict(self.rules.th), "ml_sha256": self.ml.sha256 if self.ml else None,
            "snapshot_backend": self.snaps.backend, "base_snapshot_ok": base["ok"],
            "freezer": "cgroup2" if self.freezer.use_cgroup else "sigstop", "own_cgroup_id": own_id,
            "cgroup2_options": cgroups.mount_options(),
        })
        self.responder.start()
        if self.sensor_factory is not None:
            self.sensor = self.sensor_factory(self._on_event, [self.cfg.data_root], self.families, own_id)
        elif self.cfg.sensor == "ebpf":
            from ransomguard.sensor.ebpf import EbpfSensor

            ok, why = EbpfSensor.available()
            if not ok:
                raise RuntimeError(f"eBPF sensor not available: {why}")
            self.sensor = EbpfSensor(self._on_event, [self.cfg.data_root], self.families, own_cgroup_id=own_id)
            self.sensor.start()
            self.chain.append("sensor_start", {"sensor": "ebpf-sys", "script_sha256": _sha256_path(str(self.sensor.script))})
        for target in (self._event_loop, self._tick_loop):
            threading.Thread(target=target, daemon=True, name=f"rg-agent-{target.__name__}").start()

    # -------------------------------------------------------------- events
    def _on_event(self, ev: Event) -> None:
        try:
            self.events.put_nowait(ev)
        except queue.Full:
            self.dropped += 1
            self.rules.on_event(Event("lost", ev.t, count=1))

    def _event_loop(self) -> None:
        while not self._stop.is_set() or not self.events.empty():
            try:
                ev = self.events.get(timeout=0.2)
            except queue.Empty:
                continue
            self.handle_event(ev)

    def handle_event(self, ev: Event) -> None:
        if ev.type == "sensor_heartbeat":
            return
        if ev.type in ("fork", "exec", "exit") and not self.cfg.log_process_events:
            pass
        else:
            self.chain.append("event", ev.to_body(), t=None)
        if ev.family is not None and ev.path:
            self._dirty.add(ev.family)
        dec = self.rules.on_event(ev)
        if dec is not None:
            self.decisions.append(dec)
            self.chain.append("decision", dec)
            self.responder.submit(dec)
        sd = self.entropy_only.on_event(ev)
        if sd is not None:
            self._shadow(sd)

    def _record_decision(self, dec: dict) -> None:
        self.decisions.append(dec)
        self.chain.append("decision", dec)

    def _shadow(self, sd: dict) -> None:
        self.shadow.setdefault(sd.get("family") or 0, []).append(sd)
        self.chain.append("shadow_decision", sd)

    # ----------------------------------------------------------------- tick
    def _tick_loop(self) -> None:
        next_snap = time.monotonic() + self.cfg.snapshot_interval_s
        n = 0
        while not self._stop.wait(self.cfg.heartbeat_s):
            n += 1
            now = time.monotonic_ns()
            stats = dict(self.sensor.stats) if self.sensor is not None and hasattr(self.sensor, "stats") else {}
            self.chain.append("heartbeat", {"n": n, "queue": self.events.qsize(), "dropped": self.dropped, "sensor": stats})
            dirty, self._dirty = self._dirty, set()
            for fam in dirty:
                if fam not in self.rules.fam:
                    continue
                sc = self.rules.scorecard(fam, now)
                self.chain.append("family_scores", {"family": fam, "scores": sc})
                if self.ml is not None and fam not in self._ml_fired:
                    r = self.ml.score(sc)
                    if r["alert"]:
                        self._ml_fired.add(fam)
                        self._shadow({"detector": "ml-rf-v1", "state": "CONFIRMED", "t": now, "family": fam, **r})
            if time.monotonic() >= next_snap:
                next_snap = time.monotonic() + self.cfg.snapshot_interval_s
                s = self.snaps.take(f"periodic-{n}", kind="periodic")
                self.chain.append("snapshot", {"name": s["name"], "kind": "periodic", "ok": s["ok"], "error": s.get("error", "")})

    # ------------------------------------------------------------- control
    def mark(self, body: dict) -> None:
        self.chain.append("mark", body)

    def stop(self) -> dict:
        # let queued events drain, then let the responder finish
        deadline = time.monotonic() + 10
        while not self.events.empty() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.responder.wait_idle(120)
        self._stop.set()
        if self.sensor is not None:
            self.sensor.stop()
        summary = {
            "decisions": self.decisions,
            "shadow": self.shadow,
            "responder": self.responder.summary(),
            "dropped_by_agent": self.dropped,
            "sensor": dict(getattr(self.sensor, "stats", {}) or {}),
            "snapshots": self.snaps.taken,
        }
        self.chain.append("run_end", {"decisions": len(self.decisions), "incidents": len(self.responder.incidents),
                                      "dropped_by_agent": self.dropped, "sensor": summary["sensor"]})
        self.responder.stop()
        self.shipper.flush()
        self.shipper.stop()
        self.chain.close()
        (self.run_dir / "agent-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, default=str))
        self.snaps.save_index(self.run_dir / "snapshots.json")
        return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RansomGuard VM agent (credentials on stdin)")
    ap.add_argument("--config", required=True)
    args = ap.parse_args(argv)
    cfg = AgentConfig.load(args.config)
    line = sys.stdin.buffer.readline()
    creds = RunCredentials.from_pipe(line)
    agent = Agent(cfg, creds)
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    agent.start()
    print("READY", creds.run_id, flush=True)

    def control():
        for raw in sys.stdin:
            cmd, _, rest = raw.strip().partition(" ")
            if cmd == "stop":
                break
            if cmd == "anchor" and rest.isdigit():
                agent.families.add_anchor(int(rest))
            elif cmd == "mark":
                try:
                    agent.mark(json.loads(rest))
                except ValueError:
                    pass
        done.set()

    threading.Thread(target=control, daemon=True).start()
    done.wait()
    summary = agent.stop()
    print("DONE", json.dumps({"incidents": len(summary["responder"]["incidents"]), "decisions": len(summary["decisions"])}),
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
