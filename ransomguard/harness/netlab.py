"""Remote-encryption run: host agent on the file server + network witness (core part).

Plain words
-----------
One run of the network study, on one machine:

* the "file server" is a private ``smbd`` serving the synthetic corpus;
* RansomGuard's agent runs on that file server (the host witness);
* the network witness listens to the SMB traffic (the network witness);
* the "attacker computer" is the remote emulator, connecting over SMB.

Both witnesses watch the same attack. The run records which one raised an
alarm first, how many files each let through, whether each sealed package
passes the verifier, and whether the joint seal links the two. With
``smb_encrypt`` on, the network witness is expected to be blind; that is a
result, not a failure.

In the lab the same roles are three VMs on a private bridge (lab/README.md).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from ransomguard.detect import canary as canary_mod
from ransomguard.emulator import corpus
from ransomguard.harness import launch
from ransomguard.harness.lab import REPO, DataArea, _jl
from ransomguard.host.groundtruth import GroundTruthServer, read_groundtruth
from ransomguard.host.sink import SinkServer
from ransomguard.host.store import HostStore
from ransomguard.host.verifier import check_response_order, verify_from_store, verify_net_package
from ransomguard.network.samba import Samba
from ransomguard.network.witness import NetWitness


@dataclass
class NetRunSpec:
    workload: str = "N1"  # N1 | N2 | N3 | smb_upload | smb_edit | smb_sync
    rep: int = 0
    seed: int = 11
    n_files: int = 60
    smb_encrypt: bool = False
    mode: str = "watch"  # agent mode on the file server: watch | respond
    canaries: bool = False
    delay: float = 0.05
    timeout_s: float = 180.0
    settle_s: float = 3.0

    @property
    def is_attack(self) -> bool:
        return self.workload.startswith("N")

    @property
    def run_name(self) -> str:
        return f"{self.workload}-{'smb3enc' if self.smb_encrypt else 'plain'}-{self.mode}-r{self.rep}-s{self.seed}"


def run_remote(spec: NetRunSpec, out: str | os.PathLike) -> dict:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    uid, gid = launch.ensure_user()
    area = DataArea()
    store = HostStore(out / "host")
    sink = SinkServer(store).start()
    gt = GroundTruthServer(out / "host").start()
    samba = agent = witness = None
    mono_to_epoch = time.time_ns() - time.monotonic_ns()
    try:
        share = area.data / "share"
        base = corpus.generate(share, seed=spec.seed, n_files=spec.n_files, owner=(uid, gid))
        os.chown(area.data, uid, gid)
        canaries = canary_mod.plant(share, seed=spec.seed, owner=(uid, gid)) if spec.canaries else []
        tag = os.urandom(4).hex()
        samba = Samba(out / f"samba-{tag}", str(share), "rgvictim", encrypt="required" if spec.smb_encrypt else "off").start()
        time.sleep(0.3)  # smbd's main process exists before the agent: it is an anchor, each client gets a family
        creds = store.new_run({"spec": asdict(spec), "data": str(area.data), "kind": "remote"})
        run_id = creds.run_id
        rdir = out / "vm-state" / run_id
        rdir.mkdir(parents=True)
        (rdir / "baseline.json").write_text(json.dumps(base))
        canary_mod.save_list(canaries, rdir / "canaries.json")
        cfg = {"host_url": sink.url, "data_root": str(area.data), "state_dir": str(out / "vm-state" / "agent"),
               "snap_dir": str(area.snaps), "baseline": str(rdir / "baseline.json"),
               "canaries": str(rdir / "canaries.json"), "snapshot_interval_s": 5.0,
               "responder": {"mode": spec.mode}, "host_key_fpr": store.keys.fingerprint}
        (rdir / "agent.json").write_text(json.dumps(cfg))
        env = dict(os.environ, PYTHONPATH=str(REPO))
        agent = subprocess.Popen([sys.executable, "-m", "ransomguard.respond.agent", "--config", str(rdir / "agent.json")],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(rdir / "agent.stderr", "wb"),
                                 env=env, text=True)
        agent.stdin.write(creds.to_pipe().decode())
        agent.stdin.flush()
        if not agent.stdout.readline().startswith("READY"):
            raise RuntimeError("agent did not start: " + (rdir / "agent.stderr").read_text()[-800:])
        net_alarm = threading.Event()
        witness = NetWitness(store, run_id, "lo", str(share), base, ports=(samba.port,),
                             canaries=set(canaries), on_alarm=lambda d: net_alarm.set())
        witness.start()
        store.on_package.append(lambda run, pkg, seal: witness.seal(f"agent package {pkg} received", seal))
        # the attacker (or the benign job) on its "computer"
        if spec.is_attack:
            cmd = [sys.executable, "-m", "ransomguard.network.remote_emulator", "--server", "127.0.0.1", "--share", "lab",
                   "--port", str(samba.port), "--profile", spec.workload, "--run", run_id, "--gt", gt.addr,
                   "--seed", str(spec.seed), "--delay", str(spec.delay)]
        else:
            cmd = [sys.executable, "-m", "ransomguard.network.benign_smb", "--server", "127.0.0.1", "--share", "lab",
                   "--port", str(samba.port), "--job", spec.workload, "--run", run_id, "--gt", gt.addr]
        if spec.smb_encrypt:
            cmd.append("--smb-encrypt")
        wl = launch.spawn(cmd, cgroup_name=f"{run_id}-client", env={**env, **samba.env()})
        try:
            _o, wl_err = wl.communicate(timeout=spec.timeout_s)
        except subprocess.TimeoutExpired:
            wl.kill()
            _o, wl_err = wl.communicate()
        time.sleep(spec.settle_s)
        if net_alarm.is_set() and not witness.sealed:
            witness.seal("network alarm (no agent package)")  # network-only seal
        agent.stdin.write("stop\n")
        agent.stdin.flush()
        agent.wait(timeout=180)
        time.sleep(0.5)
        witness.stop()
        res = measure_remote(store, run_id, spec, base, mono_to_epoch, samba.port)
        res.update(workload_rc=wl.returncode, workload_stderr=(wl_err or "")[-600:], parser=witness.parser.stats,
                   blind_bytes=witness.det.blind_bytes)
        (out / "results").mkdir(exist_ok=True)
        (out / "results" / f"{spec.run_name}.json").write_text(json.dumps(res, indent=2, sort_keys=True, default=str))
        return res
    finally:
        if agent is not None and agent.poll() is None:
            agent.kill()
        if samba is not None:
            samba.stop()
        gt.stop()
        sink.stop()
        area.cleanup()


def measure_remote(store: HostStore, run_id: str, spec: NetRunSpec, base: dict, mono_to_epoch: int, smb_port: int) -> dict:
    rdir = store.run_dir(run_id)
    vm = store.stored_chain(run_id)
    net = _jl(rdir / "net" / "chain.jsonl")
    gt = read_groundtruth(store.root, run_id)
    mod = [r for r in gt if r.get("kind") == "about_to"]
    t_first = min((r["t"] for r in mod), default=None)  # emulator monotonic ns (same machine)
    host_dec = [e["body"] for e in vm if e["kind"] == "decision" and e["body"]["state"] == "CONFIRMED"]
    net_dec = [e["body"] for e in net if e["kind"] == "net_decision" and e["body"]["state"] == "CONFIRMED"]

    def files_before(t_mono):
        return len({json.dumps(r["path"], sort_keys=True) for r in mod if t_mono is None or r["t"] < t_mono})

    h_t = min((d["t"] for d in host_dec), default=None)
    n_t = min((d["t"] - mono_to_epoch for d in net_dec), default=None)  # epoch ns -> monotonic ns
    res = {"run": run_id, "spec": asdict(spec), "label": "attack" if spec.is_attack else "benign",
           "files_attacked_total": len({json.dumps(r["path"], sort_keys=True) for r in mod}),
           "host": {"detected": bool(host_dec), "latency_s": round((h_t - t_first) / 1e9, 4) if h_t and t_first else None,
                    "files_before_alarm": files_before(h_t) if h_t else None,
                    "exe": [d.get("exe", {}).get("exe", {}).get("show") for d in host_dec][:1]},
           "network": {"detected": bool(net_dec), "latency_s": round((n_t - t_first) / 1e9, 4) if n_t and t_first else None,
                       "files_before_alarm": files_before(n_t) if n_t else None,
                       "clients": sorted({d.get("client") for d in net_dec}),
                       "net_events": sum(1 for e in net if e["kind"] == "net_event")}}
    first = [w for w, d in (("host", h_t), ("network", n_t)) if d is not None]
    res["first_alarm"] = min(first, key=lambda w: h_t if w == "host" else n_t) if first else None
    pkgs = []
    for e in vm:
        if e["kind"] == "seal":
            pkg = e["body"]["pkg"]
            v = verify_from_store(store.root, run_id, pkg)
            facts = list((rdir / "packages" / pkg / "process").glob("*/facts.json"))
            names_client = any(
                s.get("local", "").endswith(f":{smb_port}")
                for f in facts for s in json.loads(f.read_text()).get("sockets", []))
            pkgs.append({"pkg": pkg, "verdict": v["verdict"], "names_smb_client": names_client})
    npk = []
    for p in sorted((rdir / "net" / "packages").glob("net-*")) if (rdir / "net" / "packages").exists() else []:
        v = verify_net_package(store.root, run_id, p.name)
        npk.append({"pkg": p.name, "verdict": v["verdict"], "joint_with_vm": v["joint_with_vm"],
                    "findings": v["findings"][:3]})
    rv = [e["body"] for e in vm if e["kind"] == "recovery_verified"]
    res.update(vm_packages=pkgs, net_packages=npk, order_findings=check_response_order(vm),
               joint_sealed=any(p["joint_with_vm"] and p["verdict"] == "PASS" for p in npk),
               recovery={k: rv[-1][k] for k in ("ok", "total", "lost_count")} if rv else None)
    return res
