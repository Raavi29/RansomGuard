"""The responder: what happens after an alarm (milestones M5 to M7).

Plain words
-----------
When the detector raises a family to SUSPICIOUS or CONFIRMED, the responder
runs a fixed sequence. The order matters, because the paper's claim is that
the evidence is sealed *before* anything destroys it:

1. freeze      stop the whole family in one step (cgroup v2 freezer)
2. snapshot    take a read-only "incident snapshot" of /data
3. collect     process facts (command line, open files, memory map, program
               hash, optional memory), hashes of every file the family
               touched (read from the snapshot, not the live folder)
4. seal        write the package and append the seal entry to the chain
5. ship        push the chain to the host, then the package; the host checks
               it and returns a signed receipt
6. receipt     the receipt (or a recorded time-out) goes into the chain
7. contain     only now kill the family (S6)
8. supplement  send copies of a capped sample of touched files, each must
               match a sealed hash (R3)
9. restore     put back each damaged file from the newest snapshot taken
               before the family first touched it (S1), quarantine what the
               family created (S3)
10. verify     hash every baseline file again; recovered = same hash

Graduated mode (R4): on SUSPICIOUS the family is frozen, the responder waits
a moment for late content checks, and scores it again. If it reaches
CONFIRMED, or the deep check proves enough files damaged, it continues with step 2; otherwise it thaws the family, records
the pause, and puts the family on probation (a lower bar next time).

In "watch" mode the responder only writes the alert into the chain.
"""

from __future__ import annotations

import base64
import json
import os
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from ransomguard.chain.chain import ChainWriter
from ransomguard.chain.shipper import Shipper
from ransomguard.common.encoding import field as enc_field
from ransomguard.detect.entropy import normalised
from ransomguard.detect.magic import detect_type
from ransomguard.respond import collect, restore
from ransomguard.respond.freezer import Freezer
from ransomguard.respond.package import PackageBuilder
from ransomguard.respond.snapshot import SnapshotManager


@dataclass
class ResponderConfig:
    mode: str = "respond"  # respond | watch
    graduated: bool = True
    reprobe_s: float = 0.5
    receipt_timeout_s: float = 8.0
    memory_dump: bool = False
    memory_cap_bytes: int = 16 * 1024 * 1024
    supplement_cap_files: int = 20
    supplement_cap_bytes: int = 8 * 1024 * 1024
    restore: bool = True


@dataclass
class Incident:
    family: int
    pkg_id: str
    t_alert: int
    timings: dict = field(default_factory=dict)
    result: dict = field(default_factory=dict)


class Responder:
    def __init__(self, chain: ChainWriter, shipper: Shipper, link, detector, families, freezer: Freezer,
                 snaps: SnapshotManager, workdir: str | os.PathLike, quarantine_dir: str | os.PathLike,
                 baseline: dict, data_root: str, cfg: ResponderConfig | None = None, autostart: dict | None = None,
                 shadow_decisions=None, model_info: dict | None = None, on_decision=None):
        self.chain = chain
        self.shipper = shipper
        self.link = link
        self.det = detector
        self.families = families
        self.freezer = freezer
        self.snaps = snaps
        self.workdir = Path(workdir)
        self.qdir = Path(quarantine_dir)
        self.baseline = baseline
        self.data_root = data_root
        self.cfg = cfg or ResponderConfig()
        self.autostart = autostart
        self.shadow = shadow_decisions or (lambda fam: [])
        self.model_info = model_info or {}
        self.on_decision = on_decision or (lambda d: self.chain.append("decision", d))
        self.q: queue.Queue = queue.Queue()
        self.busy: set[int] = set()
        self.incidents: list[Incident] = []
        self.thawed: list[dict] = []
        self._n = 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True, name="rg-responder")
        self.idle = threading.Event()
        self.idle.set()

    # ------------------------------------------------------------ plumbing
    def start(self) -> "Responder":
        self._t.start()
        return self

    def stop(self, wait: float = 60.0) -> None:
        self.wait_idle(wait)
        self._stop.set()
        self._t.join(5)

    def wait_idle(self, timeout: float = 60.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.q.empty() and self.idle.is_set():
                return True
            time.sleep(0.05)
        return False

    def submit(self, decision: dict) -> None:
        fam = decision.get("family")
        if fam is None or fam in self.busy:
            return
        if self.cfg.mode == "watch":
            return
        if decision["state"] == "SUSPICIOUS" and not self.cfg.graduated:
            return
        self.busy.add(fam)
        self.idle.clear()
        self.q.put(decision)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                dec = self.q.get(timeout=0.2)
            except queue.Empty:
                self.idle.set()
                continue
            self.idle.clear()
            try:
                self.handle(dec)
            except Exception as exc:  # noqa: BLE001 - log the failure into the chain, never die silently
                self.chain.append("responder_error", {"family": dec.get("family"), "error": f"{type(exc).__name__}: {exc}"[:400]})
            finally:
                if self.q.empty():
                    self.idle.set()

    # ------------------------------------------------------------- sequence
    def handle(self, dec: dict) -> None:
        fam = dec["family"]
        members = set(self.families.members(fam)) | {fam}
        t0 = time.monotonic_ns()
        fr = self.freezer.freeze(fam, members)
        self.chain.append("freeze", {"family": fam, "trigger": dec["state"], "method": fr["method"], "ok": fr["ok"],
                                     "pids": fr["pids"], "t_start": fr["t_start"], "t_frozen": fr["t_frozen"]})
        if dec["state"] == "SUSPICIOUS" and self.det.state_of(fam) != "CONFIRMED":
            deadline = time.monotonic() + self.cfg.reprobe_s  # let queued content checks arrive and be scored
            while time.monotonic() < deadline and self.det.state_of(fam) != "CONFIRMED":
                time.sleep(0.02)
            rp = self._reprobe(fam) if self.det.state_of(fam) != "CONFIRMED" else {"skipped": "already confirmed"}
            self.chain.append("reprobe", {"family": fam, **rp})
            # Files whose whole content was compared with the snapshot and found damaged are proof, not a
            # hint: the lower bar that applies after a thaw applies here too, before anything is released.
            if self.det.state_of(fam) != "CONFIRMED" and rp.get("damaged_seen", 0) >= self.det.th.probation_confirm:
                d = self.det.force(fam, "CONFIRMED")
                d["reason"] = f"deep re-check while frozen: {rp['damaged_seen']} of {rp['checked']} files damaged"
                self.on_decision(d)
            st = self.det.state_of(fam)
            sc = self.det.scorecard(fam)
            if st != "CONFIRMED":
                th = self.freezer.thaw(fam)
                self.det.thaw(fam)
                pause = time.monotonic_ns() - fr["t_frozen"]
                rec = {"family": fam, "scores": sc, "pause_ns": pause, "method": th["method"], "probation": True}
                self.chain.append("thaw", rec)
                self.thawed.append(rec)
                self.busy.discard(fam)
                return
            self.chain.append("reprobe_confirmed", {"family": fam, "scores": sc})
        self._confirmed(fam, dec, fr, t0)

    def _reprobe(self, fam: int) -> dict:
        """Deep re-check while frozen: compare every touched original with its
        copy in the last snapshot from before the family touched it. Whole
        file, not three sample blocks, so partial encryption and late mmap
        writes are seen (E1, E4)."""
        checked = found = 0
        for path, t_first in sorted(self.det.touched(fam).items(), key=lambda x: x[1]):
            orig = self.det.original_of(path)
            if orig is None or orig in self.det.canaries:
                continue
            snap = self.snaps.before(t_first)
            if snap is None:
                continue
            try:
                old = profile(self.snaps.path_in(snap, orig))
            except (OSError, ValueError):
                continue
            try:
                cur = profile(Path(path))
            except OSError:
                continue  # gone: deletion is scored by the detector, not here
            checked += 1
            how = []
            if old["type"] != "unknown" and cur["type"] != old["type"]:
                how.append(f"type {old['type']} -> {cur['type']}")
            if cur["high_fraction"] - old["high_fraction"] >= 0.25:
                how.append(f"random-looking blocks {old['high_fraction']:.2f} -> {cur['high_fraction']:.2f}")
            if how:
                found += 1
                d = self.det.confirm_damage(fam, orig, time.monotonic_ns(), "; ".join(how))
                if d is not None:
                    d["reason"] = "deep re-check while frozen: " + "; ".join(how)
                    self.on_decision(d)
        return {"checked": checked, "damaged_seen": found}

    def _confirmed(self, fam: int, dec: dict, fr: dict, t0: int) -> None:
        self._n += 1
        pkg_id = f"pkg-{self._n}-fam{fam}"
        inc = Incident(fam, pkg_id, dec["t"])
        inc.timings.update(freeze_start=fr["t_start"], frozen=fr["t_frozen"], alert=dec["t"],
                           first_damage=dec.get("first_damage_t"))
        # 2. incident snapshot
        snap = self.snaps.take(f"incident-{self._n}", kind="incident")
        snap_ref = self.snaps.info(snap) if snap.get("ok") else snap
        self.chain.append("snapshot", {"name": snap["name"], "kind": "incident", "ok": snap["ok"],
                                       "backend": snap.get("backend"), "error": snap.get("error", "")})
        inc.timings["snapshot"] = time.monotonic_ns()
        # 3. collect
        pb = PackageBuilder(self.workdir / "packages", self.chain.run_id, pkg_id)
        final_dec = dict(dec)
        final_dec["state_at_seal"] = self.det.state_of(fam)
        final_dec["scores_at_seal"] = self.det.scorecard(fam)
        pb.add_json("decision.json", {"primary": final_dec, "shadow": self.shadow(fam), "model": self.model_info},
                    "detector", "decision")
        for pid in fr["pids"][:64]:
            pb.add_json(f"process/{pid}/facts.json", collect.process_facts(pid), "procfs", "process")
            if self.cfg.memory_dump:
                data, index = collect.memory_dump(pid, self.cfg.memory_cap_bytes)
                if data:
                    pb.add_bytes(f"process/{pid}/memory.bin", data, "procfs-mem", "memory")
                    pb.add_json(f"process/{pid}/memory-index.json", index, "procfs-mem", "memory-index")
            else:
                pb.note_skipped(f"process/{pid}/memory.bin", "memory dump turned off in config")
        if len(fr["pids"]) > 64:
            pb.note_skipped("process/*", f"{len(fr['pids']) - 64} more processes not collected (cap 64)")
        touched = self.det.touched(fam)
        if snap.get("ok"):
            hashes = collect.hash_from_snapshot(Path(snap["path"]), Path(self.data_root), list(touched))
        else:
            hashes = {"files": {}, "error": "no incident snapshot: " + snap.get("error", "")}
            pb.note_skipped("files/hashes.json", "incident snapshot failed")
        hashes["first_touch"] = {os.path.relpath(p, self.data_root): t for p, t in touched.items()
                                 if not os.path.relpath(p, self.data_root).startswith("..")}
        pb.add_json("files/hashes.json", hashes, "incident-snapshot", "file-hashes")
        pb.add_json("snapshot.json", snap_ref, "snapshot-manager", "snapshot")
        inc.timings["collected"] = time.monotonic_ns()
        # 4. seal
        seal = pb.seal(self.chain, {"name": snap["name"], "uuid": snap_ref.get("uuid")})
        inc.timings["sealed"] = time.monotonic_ns()
        # 5./6. ship and receipt
        receipt = self._ship(pb, pkg_id)
        if receipt is not None:
            self.chain.append("receipt", {"pkg": pkg_id, "seal_seq": seal["seq"], "sig": receipt["sig"],
                                          "host_time": receipt["host_time"]})
        else:
            self.chain.append("receipt_timeout", {"pkg": pkg_id, "seal_seq": seal["seq"],
                                                  "waited_s": self.cfg.receipt_timeout_s})
        inc.timings["receipt"] = time.monotonic_ns()
        # 7. contain
        k = self.freezer.kill(fam)
        self.chain.append("contain", {"family": fam, "method": k["method"], "pids": k["pids"], "left": k.get("left", [])})
        inc.timings["contained"] = time.monotonic_ns()
        # 8. supplement (best effort, after the seal)
        sup = self._supplement(pkg_id, snap, hashes) if snap.get("ok") and receipt is not None else {"skipped": True}
        self.chain.append("supplement", {"pkg": pkg_id, **{k2: v for k2, v in sup.items() if k2 != "files"}})
        # 9./10. restore and verify
        if self.cfg.restore:
            broot = self.baseline.get("root", self.data_root)
            originals = {os.path.normpath(os.path.join(broot, r)) for r in self.baseline["files"]}
            plan = restore.plan(touched, dict(self.det.origin), originals, set(self.det.canaries), self.snaps)
            res = restore.execute(plan, self.snaps, self.qdir / pkg_id)
            self.chain.append("restore", {"family": fam, "restored": len(res["restored"]), "failed": res["failed"][:50],
                                          "quarantined": len(res["quarantined"]),
                                          "plan_snapshots": sorted({a["snapshot"] or "-" for a in plan["restore"]})})
            inc.timings["restored"] = time.monotonic_ns()
            ver = restore.verify(self.baseline, broot, set(touched), self.autostart)
            self.chain.append("recovery_verified", {"family": fam, "ok": ver["ok"], "total": ver["total"],
                                                    "lost": ver["lost"][:100], "lost_count": len(ver["lost"]),
                                                    "autostart_changed": ver["autostart_changed"]})
            inc.timings["verified"] = time.monotonic_ns()
            inc.result = {"restore": {k2: len(v) for k2, v in res.items()}, "verify": {"ok": ver["ok"], "total": ver["total"],
                                                                                    "lost": len(ver["lost"])}}
        self.freezer.cleanup(fam)
        self.shipper.flush()
        inc.result.update(pkg=pkg_id, receipt=receipt is not None, contain=k["method"], frozen_pids=len(fr["pids"]))
        self.incidents.append(inc)

    def _ship(self, pb: PackageBuilder, pkg_id: str) -> dict | None:
        deadline = time.monotonic() + self.cfg.receipt_timeout_s
        files = pb.upload_files()
        while time.monotonic() < deadline:
            self.shipper.flush()
            try:
                resp = self.link.post("/v1/package", {"run": self.chain.run_id, "pkg": pkg_id, "files": files})
            except OSError:
                time.sleep(0.2)
                continue
            if resp.get("ok"):
                return resp["receipt"]
            if "already stored" in resp.get("problem", ""):
                return None
            time.sleep(0.2)
        return None

    def _supplement(self, pkg_id: str, snap: dict, hashes: dict) -> dict:
        files, total = {}, 0
        for rel, info in sorted(hashes["files"].items()):
            if "sha256" not in info:
                continue
            if len(files) >= self.cfg.supplement_cap_files or total + info["size"] > self.cfg.supplement_cap_bytes:
                break
            p = Path(snap["path"]) / rel
            try:
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            files[rel] = base64.b64encode(data).decode()
            total += len(data)
        try:
            resp = self.link.post("/v1/supplement", {"run": self.chain.run_id, "pkg": pkg_id, "files": files})
        except OSError as exc:
            return {"ok": False, "error": str(exc)[:200], "sent": len(files)}
        return {"ok": resp.get("ok", False), "sent": len(files), "stored": resp.get("stored", 0),
                "refused": len(resp.get("refused", []))}

    # --------------------------------------------------------------- report
    def summary(self) -> dict:
        return {"incidents": [{"family": i.family, "pkg": i.pkg_id, "timings": i.timings, "result": i.result}
                              for i in self.incidents],
                "thawed": self.thawed}


def profile(p: Path, cap: int = 16 * 1024 * 1024) -> dict:
    """Type and share of random-looking 4 KiB blocks of a whole file (no links followed)."""
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        data = f.read(cap)
    blocks = [data[i:i + 4096] for i in range(0, len(data), 4096)] or [b""]
    high = sum(1 for b in blocks if len(b) >= 256 and normalised(b) >= 0.97)
    return {"type": detect_type(data[:512], p.suffix), "high_fraction": high / len(blocks), "size": len(data)}


def json_dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, default=str)


__all__ = ["Responder", "ResponderConfig", "enc_field"]
