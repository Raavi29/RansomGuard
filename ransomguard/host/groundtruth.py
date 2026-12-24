"""Ground-truth receiver on the host (milestone M2, loophole V6).

Plain words
-----------
"Ground truth" is the list of what really happened, written by the emulator
itself: "about to encrypt file X" before touching it, "done with file X"
after. We compare RansomGuard's evidence with this list to score it.

The emulator sends every record over its own TCP line to the host *before*
it acts. Data already handed to the kernel's socket buffer is still delivered
if the emulator is frozen or killed a moment later, so the list survives the
very response we are testing. The host stamps each record with its own
receive time.
"""

from __future__ import annotations

import json
import socketserver
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from ransomguard.host.store import SAFE_ID


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        root: Path = self.server.root  # type: ignore[attr-defined]
        lock: threading.Lock = self.server.lock  # type: ignore[attr-defined]
        for line in self.rfile:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                run = rec.get("run", "")
                if not SAFE_ID.match(run):
                    continue
            except ValueError:
                continue
            rec["host_time"] = datetime.now(timezone.utc).isoformat()
            rec["host_mono_ns"] = time.monotonic_ns()
            out = root / "runs" / run / "groundtruth.jsonl"
            with lock:
                out.parent.mkdir(parents=True, exist_ok=True)
                with open(out, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, sort_keys=True) + "\n")


class GroundTruthServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, root: str | Path, host: str = "127.0.0.1", port: int = 0):
        super().__init__((host, port), _Handler)
        self.root = Path(root)
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self.serve_forever, name="rg-groundtruth", daemon=True)

    @property
    def addr(self) -> str:
        h, p = self.server_address[:2]
        return f"{h}:{p}"

    def start(self) -> "GroundTruthServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.shutdown()
        self.server_close()


def read_groundtruth(store_root: str | Path, run_id: str) -> list[dict]:
    p = Path(store_root) / "runs" / run_id / "groundtruth.jsonl"
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
