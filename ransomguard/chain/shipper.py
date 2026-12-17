"""Ship chain entries to the host about once a second (loopholes T1, T3, T6).

Plain words
-----------
The VM's own copy of the log can be wiped by an attacker. So the shipper
sends every new entry to the host on a short timer. The send also works as a
heartbeat: if the host stops hearing from the VM, it raises an alarm.

If the link is down, batches go into a *spool* folder (meant to live on its
own small partition with reserved space) and are re-sent when the link is
back. Nothing is dropped silently.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from ransomguard.common.encoding import canonical


class HttpLink:
    """Tiny HTTP client for the host sink. Standard library only."""

    def __init__(self, base_url: str, timeout: float = 3.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def post(self, path: str, payload: dict) -> dict:
        data = canonical(payload)
        req = urllib.request.Request(
            self.base_url + path, data=data, method="POST", headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))


class Shipper:
    def __init__(
        self,
        link: HttpLink | None,
        run_id: str,
        spool_dir: str | os.PathLike,
        interval: float = 1.0,
        on_state: Callable[[str, dict], None] | None = None,
    ):
        self.link = link
        self.run_id = run_id
        self.interval = interval
        self.spool_dir = Path(spool_dir)
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self._pending: list[dict] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._link_up = True
        self._on_state = on_state
        self.sent_batches = 0
        self.last_acked_seq = -1
        self._spool_n = 0
        self._flush_lock = threading.Lock()

    # called by ChainWriter for every new entry
    def offer(self, entry: dict) -> None:
        with self._lock:
            self._pending.append(entry)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="rg-shipper", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.flush()
            self._stop.wait(self.interval)
        self.flush()

    def flush(self) -> bool:
        """Send spooled batches first (oldest first), then pending entries."""
        with self._flush_lock:
            with self._lock:
                batch, self._pending = self._pending, []
            if batch:
                self._spool_write(batch)
            return self._drain_spool()

    def _spool_write(self, batch: list[dict]) -> None:
        self._spool_n += 1
        name = self.spool_dir / f"{time.monotonic_ns():020d}-{self._spool_n:06d}.json"
        tmp = name.with_suffix(".tmp")
        tmp.write_bytes(canonical({"run": self.run_id, "entries": batch}))
        os.replace(tmp, name)

    def _drain_spool(self) -> bool:
        if self.link is None:
            return False
        for path in sorted(self.spool_dir.glob("*.json")):
            payload = json.loads(path.read_bytes())
            try:
                resp = self.link.post("/v1/chain", payload)
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                if self._link_up:
                    self._link_up = False
                    if self._on_state:
                        self._on_state("link_down", {"error": str(exc)[:200]})
                return False
            if not resp.get("ok", False):
                # the host refused the batch; keep it for the record and move on
                path.rename(path.with_suffix(".refused"))
                continue
            self.last_acked_seq = max(self.last_acked_seq, payload["entries"][-1]["seq"])
            self.sent_batches += 1
            path.unlink()
            if not self._link_up:
                self._link_up = True
                if self._on_state:
                    self._on_state("link_up", {})
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
