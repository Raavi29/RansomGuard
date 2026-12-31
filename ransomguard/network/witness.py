"""The network witness: a second, independent observer on the host (core part).

Plain words
-----------
The host agent sees what happens *inside* a machine. Much real ransomware
encrypts files on a file server from another computer ("remote
encryption"); then the file server only sees its own file-sharing program
writing. The network witness listens on the host's virtual network bridge,
where the victim machines cannot reach it, and keeps its own record:

* a packet capture in a ring of files (the last N MB, ``tcpdump -C -W``);
* every SMB file operation it can read from the traffic (``smb2.py``),
  written into its *own* hash chain, with a key only the host has;
* the same damage rules as the host agent, per client address
  (``detector.py``), so it can raise its own alarm;
* optionally, Zeek's logs (``smb_files.log``, ``conn.log``) from the same
  bridge, sealed as extra evidence.

When either witness raises an alarm, or when the host receives the agent's
sealed package, the network witness seals its own package for the incident
window: pcap ring files, parsed events, its decisions and Zeek logs. The
seal entry names the agent's seal (if there is one), and the host writes a
signed *joint seal* custody record that holds both seal hashes. That is the
claim: host and network evidence sealed together, at detection time.

In the lab the bridge is ``virbr-rg`` (see lab/); in tests it is loopback.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from ransomguard.chain.chain import ChainWriter, entry_hash
from ransomguard.host.store import HostStore
from ransomguard.network.detector import NetDetector
from ransomguard.network.smb2 import SMB2Parser, read_pcap
from ransomguard.respond.package import PackageBuilder


class NetWitness:
    def __init__(self, store: HostStore, run_id: str, iface: str, share_root: str, baseline: dict | None = None,
                 ports: tuple[int, ...] = (445,), ring_mb: int = 8, ring_files: int = 16,
                 zeek_log_dir: str | None = None, window_s: float = 120.0, on_alarm=None, canaries=None):
        self.store = store
        self.run_id = run_id
        self.iface = iface
        self.ports = tuple(ports)
        self.dir = store.run_dir(run_id) / "net"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ring_dir = self.dir / "ring"
        self.ring_dir.mkdir(exist_ok=True)
        self.ring_mb, self.ring_files = ring_mb, ring_files
        self.zeek_log_dir = zeek_log_dir
        self.window_s = window_s
        self.creds = store.keys.new_run(f"{run_id}-net")
        self.chain = ChainWriter(self.creds.run_id, self.creds.key0, self.creds.nonce, self.dir / "chain.jsonl")
        self.parser = SMB2Parser(self.ports)
        self.det = NetDetector(share_root, baseline, canaries)
        self.events: list[dict] = []
        self.decisions: list[dict] = []
        self.on_alarm = on_alarm
        self.procs: list[subprocess.Popen] = []
        self.ready = threading.Event()
        self._lock = threading.Lock()
        self._n = 0
        self.sealed: list[dict] = []

    # ------------------------------------------------------------ capture
    def _bpf_filter(self) -> str:
        return " or ".join(f"tcp port {p}" for p in self.ports)

    def start(self) -> "NetWitness":
        self.chain.append("net_start", {"iface": self.iface, "ports": list(self.ports), "vm_run": self.run_id,
                                        "ring_mb": self.ring_mb, "ring_files": self.ring_files})
        # With -C, tcpdump gives up root before it opens the first file and then cannot write into our
        # folder: it exits at once and no packet is kept. -Z root keeps the rights the witness has anyway.
        ring = subprocess.Popen(["tcpdump", "-Z", "root", "--immediate-mode", "-i", self.iface, "-n", "-U", "-s", "0", "-C", str(self.ring_mb), "-W",
                                 str(self.ring_files), "-w", str(self.ring_dir / "ring.pcap"), self._bpf_filter()],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        live = subprocess.Popen(["tcpdump", "-i", self.iface, "-n", "-U", "-s", "0", "-w", "-", self._bpf_filter()],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.procs = [ring, live]
        threading.Thread(target=self._read, args=(live,), daemon=True, name="rg-net-live").start()
        for p in self.procs:  # wait until both report "listening on"
            threading.Thread(target=self._stderr, args=(p,), daemon=True).start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self._listening < 2:
            time.sleep(0.05)
        if self._listening < 2 or any(p.poll() is not None for p in self.procs):
            err = b" | ".join(self._stderr_tail).decode(errors="replace")[-300:]
            self.chain.append("net_error", {"error": "capture did not start: " + err})
            raise RuntimeError("packet capture did not start: " + err)
        self.ready.set()
        return self

    _listening = 0
    _stderr_tail: list = []

    def _stderr(self, p: subprocess.Popen) -> None:
        for line in p.stderr:
            self._stderr_tail = (self._stderr_tail + [line.strip()])[-5:]
            if b"listening on" in line:
                self._listening += 1

    def _read(self, p: subprocess.Popen) -> None:
        try:
            for t, lt, frame in read_pcap(p.stdout):
                for ne in self.parser.feed_frame(t, lt, frame):
                    self.handle(ne)
        except Exception as exc:  # noqa: BLE001 - record, never crash silently
            self.chain.append("net_error", {"error": f"{type(exc).__name__}: {exc}"[:300]})

    def handle(self, ne) -> None:
        body = ne.to_body()
        with self._lock:
            self.events.append(body)
            self.chain.append("net_event", body)
            d = self.det.on_event(ne)
            if d is not None:
                self.decisions.append(d)
                self.chain.append("net_decision", d)
        if d is not None and self.on_alarm is not None and d["state"] == "CONFIRMED":
            self.on_alarm(d)

    def stop(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(3)
                except subprocess.TimeoutExpired:
                    p.kill()
        self.chain.append("net_stop", {"stats": self.parser.stats, "blind_bytes": self.det.blind_bytes,
                                       "events": len(self.events), "decisions": len(self.decisions)})
        self.chain.close()

    # --------------------------------------------------------------- seal
    def seal(self, reason: str, vm_seal: dict | None = None) -> dict:
        """Seal the network evidence for the incident window into the network chain,
        and write the signed joint-seal custody record."""
        with self._lock:
            self._n += 1
            pkg_id = f"net-{self._n}"
            pb = PackageBuilder(self.dir / "packages-work", self.creds.run_id, pkg_id)
            now = time.time()
            for f in sorted(self.ring_dir.glob("ring.pcap*")):
                try:
                    if now - f.stat().st_mtime <= self.window_s + 60:
                        pb.add_bytes(f"pcap/{f.name}", f.read_bytes(), "tcpdump-ring", "pcap")
                except OSError:
                    pb.note_skipped(f"pcap/{f.name}", "rotated away while copying")
            if not any(self.ring_dir.glob("ring.pcap*")):
                pb.note_skipped("pcap/*", "no packet file in the ring")
            recent = [e for e in self.events if e["t"] >= now - self.window_s]
            pb.add_bytes("net_events.jsonl", "".join(json.dumps(e, sort_keys=True) + "\n" for e in recent).encode(),
                         "smb2-parser", "net-events")
            pb.add_json("decision.json", {"network": self.decisions, "reason": reason,
                                          "clients": self.det.clients, "blind_bytes": self.det.blind_bytes},
                        "net-detector", "decision")
            if self.zeek_log_dir and Path(self.zeek_log_dir).is_dir():
                for lf in sorted(Path(self.zeek_log_dir).glob("*.log")):
                    pb.add_bytes(f"zeek/{lf.name}", lf.read_bytes(), "zeek", "zeek-log")
            else:
                pb.note_skipped("zeek/*", "no Zeek log folder configured")
            extra = {"reason": reason, "vm_run": self.run_id}
            if vm_seal is not None:
                extra["vm_seal"] = {"seq": vm_seal["seq"], "hash": entry_hash(vm_seal)}
            seal = pb.seal(self.chain, {"pcap_window_s": self.window_s}, extra)
            dest = self.dir / "packages" / pkg_id
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(pb.dir, dest)
            for root, _d, files in os.walk(dest):
                for n in files:
                    os.chmod(os.path.join(root, n), 0o444)
            joint = self.store.custody(self.run_id, "net-witness", "joint_seal", {
                "net_pkg": pkg_id, "net_seal_seq": seal["seq"], "net_seal_hash": entry_hash(seal),
                "vm_seal": extra.get("vm_seal"), "reason": reason})
            rec = {"pkg": pkg_id, "seal": seal, "joint": joint}
            self.sealed.append(rec)
            return rec
