"""One lab run, end to end, on one machine (container pilot or inside the VM).

Plain words
-----------
``run_one`` does everything for one workload:

1. makes a fresh data folder (a new Btrfs subvolume when it can) with the
   synthetic corpus, owned by the victim user, and plants canaries;
2. starts the host side: the sink (chain + packages), the ground-truth line;
3. starts the agent and hands it the run key on its standard input;
4. starts the workload as the victim user in its own cgroup;
5. waits for it to finish (or be stopped by RansomGuard), stops the agent;
6. runs the separate verifier on every sealed package and the response-order
   check on the host's chain;
7. works out this run's numbers from the host's records and the ground truth
   (never from what the VM says about itself);
8. deletes the data folder and snapshots.

In the real lab the host side runs on the host machine and the agent inside
the VM; the steps are the same, only the transport differs (see
``lab/README.md``).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ransomguard.benign.workloads import WORKLOADS
from ransomguard.common import cgroups
from ransomguard.detect import canary as canary_mod
from ransomguard.emulator import corpus
from ransomguard.emulator.profiles import PROFILES
from ransomguard.harness import launch
from ransomguard.host.groundtruth import GroundTruthServer, read_groundtruth
from ransomguard.host.sink import SinkServer
from ransomguard.host.store import HostStore
from ransomguard.host.verifier import check_response_order, verify_from_store

REPO = Path(__file__).resolve().parents[2]
C_EMU = REPO / "ransomguard" / "emulator" / "c" / "rg_emulator2"
BTRFS_MNT = Path(os.environ.get("RG_BTRFS_MNT", "/mnt/rgdata"))


@dataclass
class RunSpec:
    workload: str  # attack profile (P1..P11) or benign workload name
    rep: int = 0
    seed: int = 11
    n_files: int = 120
    canaries: bool = True
    mode: str = "respond"  # respond | watch | none (no agent: overhead baseline)
    emulator: str = "py"  # py | c
    delay: float | None = 0.02  # per-file pause override (None = profile default)
    max_files: int | None = None
    snapshot_interval_s: float = 5.0
    thresholds: dict = field(default_factory=dict)
    responder: dict = field(default_factory=dict)
    ml_model: str = ""
    timeout_s: float = 180.0
    settle_s: float = 2.5
    agent_module: str = "ransomguard.respond.agent"  # the timing study swaps in its own responder

    @property
    def is_attack(self) -> bool:
        return self.workload in PROFILES

    @property
    def run_name(self) -> str:
        return f"{self.workload}-{self.emulator if self.is_attack else 'b'}-{self.mode}-r{self.rep}-s{self.seed}"


class DataArea:
    """A fresh data folder (Btrfs subvolume if possible) plus a snapshot folder on the same file system."""

    def __init__(self, base: Path | None = None):
        tag = uuid.uuid4().hex[:8]
        self.btrfs = base is None and os.geteuid() == 0 and BTRFS_MNT.is_mount()
        if self.btrfs:
            self.top = BTRFS_MNT / f"run-{tag}"
            self.top.mkdir()
            self.data = self.top / "data"
            subprocess.run(["btrfs", "subvolume", "create", str(self.data)], check=True, capture_output=True)
        else:
            self.top = (base or Path("/tmp")) / f"rg-run-{tag}"
            self.data = self.top / "data"
            self.data.mkdir(parents=True)
        self.snaps = self.top / "snaps"
        os.chmod(self.top, 0o755)

    def cleanup(self) -> None:
        if self.btrfs:
            if self.snaps.exists():
                for s in self.snaps.iterdir():
                    subprocess.run(["btrfs", "subvolume", "delete", str(s)], capture_output=True)
            subprocess.run(["btrfs", "subvolume", "delete", str(self.data)], capture_output=True)
        for dirpath, dirnames, filenames in os.walk(self.top):
            for d in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, d), 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.top, ignore_errors=True)


def _workload_cmd(spec: RunSpec, run_id: str, target: Path, work: Path, root: Path, gt_addr: str) -> list[str]:
    if spec.is_attack:
        if spec.emulator == "c":
            cmd = [str(C_EMU), "--target", str(target), "--profile", spec.workload, "--run", run_id, "--gt", gt_addr,
                   "--allowed-root", str(root), "--seed", str(spec.seed)]
        else:
            cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(target), "--profile",
                   spec.workload, "--run", run_id, "--gt", gt_addr, "--allowed-root", str(root), "--seed", str(spec.seed)]
        if spec.delay is not None and spec.workload != "P6":
            cmd += ["--delay", str(spec.delay)]
        if spec.max_files:
            cmd += ["--max-files", str(spec.max_files)]
        return cmd
    return [sys.executable, "-m", "ransomguard.benign.workloads", "--workload", spec.workload, "--target", str(target),
            "--work", str(work), "--run", run_id, "--gt", gt_addr]


def _jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []


def run_one(spec: RunSpec, out: str | os.PathLike, keep_data: bool = False) -> dict:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    uid, gid = launch.ensure_user()
    area = DataArea()
    host_root = out / "host"
    vm_state = out / "vm-state"
    vm_state.mkdir(parents=True, exist_ok=True)
    os.chmod(vm_state, 0o700)
    store = HostStore(host_root)
    sink = SinkServer(store).start()
    gt = GroundTruthServer(host_root).start()
    agent = None
    t_wall0 = time.time()
    try:
        # 1. data
        target = area.data / "corpus"
        work = area.data / "work"
        base = corpus.generate(target, seed=spec.seed, n_files=spec.n_files, owner=(uid, gid))
        work.mkdir()
        os.chown(work, uid, gid)
        os.chown(area.data, uid, gid)
        canaries = canary_mod.plant(target, seed=spec.seed, owner=(uid, gid)) if spec.canaries else []
        # 2./3. host side + agent
        creds = store.new_run({"spec": asdict(spec), "data": str(area.data)})
        run_id = creds.run_id
        rdir = vm_state / run_id
        rdir.mkdir()
        (rdir / "baseline.json").write_text(json.dumps(base))
        canary_mod.save_list(canaries, rdir / "canaries.json")
        cfg = {
            "host_url": sink.url, "data_root": str(area.data), "state_dir": str(vm_state / "agent"),
            "snap_dir": str(area.snaps), "baseline": str(rdir / "baseline.json"), "canaries": str(rdir / "canaries.json"),
            "snapshot_interval_s": spec.snapshot_interval_s, "thresholds": spec.thresholds,
            "responder": {"mode": spec.mode, **spec.responder}, "ml_model": spec.ml_model,
            "host_key_fpr": store.keys.fingerprint,
        }
        (rdir / "agent.json").write_text(json.dumps(cfg, indent=2))
        env = dict(os.environ, PYTHONPATH=str(REPO))
        if spec.mode == "none":
            return _run_without_agent(spec, out, store, run_id, target, work, area, gt, env, t_wall0)
        agent = subprocess.Popen([sys.executable, "-m", spec.agent_module, "--config", str(rdir / "agent.json")],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(rdir / "agent.stderr", "wb"),
                                 env=env, text=True)
        agent.stdin.write(creds.to_pipe().decode())
        agent.stdin.flush()
        line = agent.stdout.readline()
        if not line.startswith("READY"):
            raise RuntimeError("agent did not start: " + (rdir / "agent.stderr").read_text()[-800:])
        store.start_watchdog(silence_limit=5.0)
        # 4. workload
        cmd = _workload_cmd(spec, run_id, target, work, area.data, gt.addr)
        agent.stdin.write("mark " + json.dumps({"what": "workload_start", "workload": spec.workload}) + "\n")
        agent.stdin.flush()
        t0 = time.monotonic_ns()
        cg_name = f"{run_id}"
        wl = launch.spawn(cmd, cgroup_name=cg_name, env=env)
        try:
            wl_out, wl_err = wl.communicate(timeout=spec.timeout_s)
        except subprocess.TimeoutExpired:
            wl.kill()
            wl_out, wl_err = wl.communicate()
        t1 = time.monotonic_ns()
        usage = launch.workload_usage(cg_name)
        # 5. stop the agent
        time.sleep(spec.settle_s)
        agent.stdin.write("mark " + json.dumps({"what": "workload_end", "rc": wl.returncode}) + "\n")
        agent.stdin.write("stop\n")
        agent.stdin.flush()
        try:
            agent.wait(timeout=180)
        except subprocess.TimeoutExpired:
            agent.kill()
        store.stop_watchdog()
        # 6./7. verify and measure on the HOST side
        res = measure(store, run_id, spec, wl.pid, t0, t1, base, canaries)
        res.update(workload_rc=wl.returncode, workload_stderr=(wl_err or "")[-600:], usage=usage,
                   data_backend="btrfs" if area.btrfs else "copy", wall_s=round(time.time() - t_wall0, 2))
        (out / "results").mkdir(exist_ok=True)
        (out / "results" / f"{spec.run_name}.json").write_text(json.dumps(res, indent=2, sort_keys=True, default=str))
        with open(out / "ml-samples.jsonl", "a") as f:
            for s in res.pop("_ml_samples", []):
                f.write(json.dumps(s) + "\n")
        return res
    finally:
        if agent is not None and agent.poll() is None:
            agent.kill()
        gt.stop()
        sink.stop()
        if cgroups.available():
            try:
                rid = locals().get("run_id")
                if rid:
                    cgroups.remove(cgroups.group("workloads", rid), timeout=0.5)
            except OSError:
                pass
        if not keep_data:
            area.cleanup()


def _run_without_agent(spec, out, store, run_id, target, work, area, gt, env, t_wall0) -> dict:
    """Overhead baseline: the same workload with no RansomGuard running."""
    cmd = _workload_cmd(spec, run_id, target, work, area.data, gt.addr)
    t0 = time.monotonic_ns()
    wl = launch.spawn(cmd, cgroup_name=run_id, env=env)
    try:
        _o, err = wl.communicate(timeout=spec.timeout_s)
    except subprocess.TimeoutExpired:
        wl.kill()
        _o, err = wl.communicate()
    t1 = time.monotonic_ns()
    res = {"run": run_id, "spec": asdict(spec), "label": "attack" if spec.is_attack else "benign", "mode": "none",
           "workload_s": round((t1 - t0) / 1e9, 3), "usage": launch.workload_usage(run_id), "workload_rc": wl.returncode,
           "workload_stderr": (err or "")[-600:], "wall_s": round(time.time() - t_wall0, 2),
           "data_backend": "btrfs" if area.btrfs else "copy"}
    (out / "results").mkdir(exist_ok=True)
    (out / "results" / f"{spec.run_name}.json").write_text(json.dumps(res, indent=2, sort_keys=True, default=str))
    return res


def measure(store: HostStore, run_id: str, spec: RunSpec, wl_pid: int, t0: int, t1: int, base: dict,
            canaries: list[str]) -> dict:
    rdir = store.run_dir(run_id)
    chain = store.stored_chain(run_id)
    gt = read_groundtruth(store.root, run_id)
    alarms = _jl(rdir / "alarms.jsonl")
    attack_fam = wl_pid if spec.is_attack else None

    by_kind: dict[str, list[dict]] = {}
    for e in chain:
        by_kind.setdefault(e["kind"], []).append(e)
    decisions = [e["body"] for e in by_kind.get("decision", [])]
    shadows = [e["body"] for e in by_kind.get("shadow_decision", [])]
    freezes = [e["body"] for e in by_kind.get("freeze", [])]
    thaws = [e["body"] for e in by_kind.get("thaw", [])]

    # ground truth: when did the attack start damaging files, and which files
    gt_mod = [r for r in gt if r.get("kind") in ("about_to_modify", "about_to")]
    gt_done = [r for r in gt if r.get("kind") in ("done", "modified", "file_done")]
    t_first = min((r["t"] for r in gt_mod), default=None)

    def first(decs, fam=None, state="CONFIRMED"):
        c = [d for d in decs if d.get("state") == state and (fam is None or d.get("family") == fam)]
        return min(c, key=lambda d: d["t"]) if c else None

    res: dict = {"run": run_id, "spec": asdict(spec), "label": "attack" if spec.is_attack else "benign",
                 "chain_entries": len(chain), "alarms": alarms, "workload_s": round((t1 - t0) / 1e9, 3)}
    if spec.is_attack:
        conf = first(decisions, attack_fam)
        susp = first(decisions, attack_fam, "SUSPICIOUS")
        other = [d for d in decisions if d.get("family") != attack_fam and d.get("state") == "CONFIRMED"]
        frz = [f for f in freezes if f["family"] == attack_fam]
        t_frozen = frz[0]["t_frozen"] if frz else None
        t_final = frz[-1]["t_frozen"] if frz else None

        def touched_before(t):
            return len({json.dumps(r.get("path"), sort_keys=True) for r in gt_mod if t is None or r["t"] < t})

        files_before_freeze = touched_before(t_final)
        res.update(
            detected=conf is not None,
            suspicious=susp is not None,
            detection_latency_s=round((conf["t"] - t_first) / 1e9, 4) if conf and t_first else None,
            first_alarm_latency_s=round((min(d["t"] for d in [x for x in (conf, susp) if x]) - t_first) / 1e9, 4)
            if (conf or susp) and t_first else None,
            freeze_latency_s=round((t_frozen - t_first) / 1e9, 4) if t_frozen and t_first else None,
            files_attacked_total=len({json.dumps(r.get("path"), sort_keys=True) for r in gt_mod}),
            files_touched_before_freeze=files_before_freeze,  # before the freeze that led to containment
            files_touched_before_first_freeze=touched_before(t_frozen),
            final_freeze_latency_s=round((t_final - t_first) / 1e9, 4) if t_final and t_first else None,
            other_family_alerts=len(other),
            shadow={s["detector"]: {"fired": True, "latency_s": round((s["t"] - t_first) / 1e9, 4) if t_first else None,
                                    "family_match": s.get("family") == attack_fam} for s in shadows},
        )
    else:
        fp = [d for d in decisions if d.get("state") == "CONFIRMED"]
        res.update(false_positive=bool(fp), suspicious=any(d.get("state") == "SUSPICIOUS" for d in decisions),
                   thaws=len(thaws), pause_s=round(sum(t["pause_ns"] for t in thaws) / 1e9, 3),
                   shadow={s["detector"]: {"fired": True} for s in shadows})
    # response and evidence
    seals = by_kind.get("seal", [])
    pkgs = []
    for s in seals:
        pkg = s["body"]["pkg"]
        v = verify_from_store(store.root, run_id, pkg) if (rdir / "packages" / pkg).exists() else {"verdict": "MISSING"}
        pkgs.append({"pkg": pkg, "verdict": v["verdict"], "findings": v.get("findings", [])[:5]})
    order = check_response_order(chain)
    rv = by_kind.get("recovery_verified", [])
    timing = {}
    if freezes and seals:
        fz = freezes[-1]
        idx = {e["kind"]: e for e in chain}
        timing = {
            "freeze_to_seal_s": round((seals[0]["t"] - fz["t_frozen"]) / 1e9, 4),
            "seal_to_receipt_s": round((idx["receipt"]["t"] - seals[0]["t"]) / 1e9, 4) if "receipt" in idx else None,
            "detect_to_contain_s": round((idx["contain"]["t"] - fz["t_start"]) / 1e9, 4) if "contain" in idx else None,
        }
    res.update(
        packages=pkgs,
        evidence_verified=bool(pkgs) and all(p["verdict"] == "PASS" for p in pkgs),
        order_findings=order,
        response_timing=timing,
        receipt=bool(by_kind.get("receipt")),
        receipt_timeout=bool(by_kind.get("receipt_timeout")),
        recovery=rv[-1]["body"] if rv else None,
        recovered_all=bool(rv) and rv[-1]["body"]["lost_count"] == 0,
        canaries=len(canaries),
        lost_events=max((e["body"].get("sensor", {}).get("lost", 0) for e in by_kind.get("heartbeat", [])), default=0),
    )
    # ML training rows: the last scorecard of every family that touched /data
    last: dict[int, dict] = {}
    for e in by_kind.get("family_scores", []):
        last[e["body"]["family"]] = e["body"]["scores"]
    res["_ml_samples"] = [
        {"run": run_id, "profile": spec.workload, "label": int(spec.is_attack and fam == attack_fam), "family": fam,
         "x": [float(sc.get(k, 0)) for k in __import__("ransomguard.detect.ml", fromlist=["FEATURES"]).FEATURES]}
        for fam, sc in last.items() if spec.is_attack and fam == attack_fam or not spec.is_attack
    ]
    return res


ALL_BENIGN = sorted(w for w in WORKLOADS if w != "idle")
