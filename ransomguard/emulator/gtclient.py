"""Ground-truth sender used by the emulator and benign workloads.

Each record is written to a TCP socket and handed to the kernel *before*
the action it describes. See ``ransomguard/host/groundtruth.py``.
"""

from __future__ import annotations

import json
import os
import socket
import time

from ransomguard.common.encoding import field


class GroundTruth:
    def __init__(self, addr: str | None, run_id: str, source: str, profile: str = ""):
        self.run_id = run_id
        self.source = source
        self.profile = profile
        self.seq = 0
        self.sock = None
        if addr:
            host, port = addr.rsplit(":", 1)
            self.sock = socket.create_connection((host, int(port)), timeout=5)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    @property
    def connected(self) -> bool:
        return self.sock is not None

    def send(self, kind: str, **data) -> dict:
        rec = {
            "run": self.run_id,
            "src": self.source,
            "profile": self.profile,
            "pid": os.getpid(),
            "seq": self.seq,
            "t": time.monotonic_ns(),
            "kind": kind,
            **data,
        }
        self.seq += 1
        if self.sock is not None:
            self.sock.sendall((json.dumps(rec, sort_keys=True) + "\n").encode())
        return rec

    def path(self, p) -> dict:
        return field(os.fspath(p))

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            self.sock.close()
            self.sock = None
