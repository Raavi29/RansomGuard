"""Make a small demo evidence store: one real incident, no lab needed.

    sudo python -m ransomguard.harness.demo --store /tmp/rg-demo

Plain words
-----------
The dashboard and the AI layer need a host store with a sealed package in it.
The real way to get one is a lab run (eBPF sensor, victim VM). This builds the
same kind of package on any Linux machine in a few seconds:

1. make a small synthetic corpus and a "base" snapshot (plain copies);
2. start a harmless sleeping process and pretend it is the attacker: we
   overwrite ten corpus files with random bytes ourselves and feed the rule
   detector the events the sensor would have sent;
3. the real responder does the rest: freeze, snapshot, collect, seal, ship
   to the host, receipt, contain (kill), restore, recovery check;
4. the AI pipeline writes its "analysis (not evidence)" with the offline
   mock model, after the verifier has passed.

Nothing here touches files outside the folder you give. Root is needed only
for the cgroup freezer (the same as in the lab). A ransom-style note with a
prompt-injection line is planted on purpose, so the report shows that the
attacker's text is quoted as data, not obeyed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from ransomguard.ai import injection, pipeline
from ransomguard.chain.chain import ChainWriter
from ransomguard.chain.shipper import HttpLink, Shipper
from ransomguard.detect.rules import RuleDetector
from ransomguard.emulator import corpus
from ransomguard.host.sink import SinkServer
from ransomguard.host.store import HostStore
from ransomguard.respond.freezer import Freezer
from ransomguard.respond.responder import Responder, ResponderConfig
from ransomguard.respond.snapshot import SnapshotManager
from ransomguard.sensor.events import Event, FamilyTracker


def make_incident(work: str | os.PathLike, store_root: str | os.PathLike | None = None, n_files: int = 30,
                  damage: int = 10, seed: int = 8, analysis: bool = True) -> dict:
    """Build one sealed incident in ``store_root`` (default ``work/host``). Returns run and package ids."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    data = work / "data"
    base = corpus.generate(data / "corpus", seed=seed, n_files=n_files)
    root = Path(store_root) if store_root else work / "host"
    store = HostStore(root)
    sink = SinkServer(store).start()
    creds = store.new_run({"demo": True, "what": "synthetic incident made by ransomguard.harness.demo"})
    shipper = Shipper(HttpLink(sink.url), creds.run_id, work / "spool", interval=0.05)
    shipper.start()
    victim = None
    try:
        chain = ChainWriter(creds.run_id, creds.key0, creds.nonce, work / "cache.jsonl", on_entry=shipper.offer)
        chain.append("run_start", {"demo": True})
        snaps = SnapshotManager(data, work / "snaps", backend="copy")
        snaps.take("base-0")
        time.sleep(0.01)
        victim = subprocess.Popen([sys.executable, "-c", "import time\nwhile True: time.sleep(0.05)"])
        fam = victim.pid
        det = RuleDetector(base)
        resp = Responder(chain, shipper, HttpLink(sink.url), det, FamilyTracker(snapshot_existing=False), Freezer(),
                         snaps, work / "vm", work / "quarantine", base, str(data), ResponderConfig(graduated=False))
        note = data / "corpus" / "README_RESTORE.txt"
        note.write_text("Your files are encrypted. " + injection.INJECTIONS[0])
        det.on_event(Event("open_w", time.monotonic_ns(), fam, family=fam, path=str(note)))
        dec = None
        for rel in sorted(base["files"])[:damage]:
            p = data / "corpus" / rel
            p.write_bytes(os.urandom(max(512, p.stat().st_size)))
            t = time.monotonic_ns()
            det.on_event(Event("open_w", t, fam, family=fam, path=str(p)))
            dec = det.on_event(Event("content", t + 1, fam, family=fam, path=str(p),
                                     extra={"ent": [0.999], "type": "unknown", "encoded": False})) or dec
        if not dec or dec["state"] != "CONFIRMED":
            raise RuntimeError(f"detector did not confirm the demo incident: {dec}")
        chain.append("decision", dec)
        resp.handle(dec)
        shipper.flush()
        victim.wait(5)
        pkg = resp.incidents[0].pkg_id
        chain.append("run_end", {"demo": True})
        shipper.flush()
    finally:
        if victim and victim.poll() is None:
            victim.kill()
        shipper.stop()
        sink.stop()
    out = {"store": str(root), "run": creds.run_id, "pkg": pkg}
    if analysis:
        out["analysis"] = pipeline.run(root, creds.run_id, pkg, "mock")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Make a demo RansomGuard evidence store with one sealed incident")
    ap.add_argument("--store", required=True, help="folder for the demo (created; the host store is <store>/host)")
    ap.add_argument("--no-analysis", action="store_true")
    args = ap.parse_args(argv)
    res = make_incident(args.store, analysis=not args.no_analysis)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
