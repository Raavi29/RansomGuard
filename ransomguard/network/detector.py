"""Network-side detector: the same damage rules, seen from the wire.

Plain words
-----------
The network witness does not get a second, different rule book. It feeds
what it sees in SMB traffic into the *same* rule detector the host agent
uses, so "host only", "network only" and "both" can be compared fairly:

* a client's IP address plays the role of the process family;
* a WRITE to a file that existed before the run, with random-looking data,
  counts as damage (when SMB3 encryption is off, the data is visible);
* RENAME to a new extension, and DELETE of an original after the client
  wrote new random-looking files in the same folder, count as they do on the
  host.

With SMB3 encryption on, the witness sees only sizes ("encrypted" events):
it cannot score anything, and the run is reported as blind.
"""

from __future__ import annotations

import ipaddress
import os

from ransomguard.detect.rules import RuleDetector, Thresholds
from ransomguard.network.smb2 import NetEvent
from ransomguard.sensor.events import Event


def client_family(client: str) -> int:
    """Stable number for a client address (its IP, without the port)."""
    ip = client.rsplit(":", 1)[0].strip("[]")
    try:
        return int(ipaddress.ip_address(ip)) & 0x7FFFFFFF or 1
    except ValueError:
        return abs(hash(ip)) & 0x7FFFFFFF


class NetDetector:
    name = "net-smb-v1"

    def __init__(self, share_root: str, baseline: dict | None = None, canaries: set[str] | None = None,
                 thresholds: Thresholds | None = None, high: float = 0.97):
        self.share_root = os.path.normpath(share_root)
        self.rules = RuleDetector(baseline, canaries, thresholds, data_root=share_root)
        self.rules.name = self.name
        self.rules.live_identity = False  # client numbers are not local processes
        self.high = high
        self.clients: dict[int, str] = {}
        self.blind_bytes = 0

    def _local(self, smb_path: str | None) -> str | None:
        if not smb_path:
            return None
        return os.path.normpath(os.path.join(self.share_root, smb_path.lstrip("/")))

    def on_event(self, ne: NetEvent) -> dict | None:
        if ne.op == "encrypted":
            self.blind_bytes += ne.nbytes
            return None
        fam = client_family(ne.client)
        self.clients[fam] = ne.client.rsplit(":", 1)[0]
        t = int(ne.t * 1e9)
        path = self._local(ne.path)
        ev = None
        if ne.op == "write" and path:
            if ne.ent is None:
                ev = Event("open_w", t, fam, family=fam, path=path, src="net")
            else:
                orig = self.rules.original_of(path)
                base_t = self.rules.base_types.get(orig or "", "unknown")
                high = ne.ent >= self.high
                typ = "unknown" if high else base_t
                ev = Event("content", t, fam, family=fam, path=path, src="net",
                           extra={"ent": [ne.ent], "type": typ, "encoded": False, "offset": ne.offset})
        elif ne.op == "rename" and path:
            ev = Event("rename", t, fam, family=fam, path=path, path2=self._local(ne.path2), src="net")
        elif ne.op == "delete" and path:
            ev = Event("unlink", t, fam, family=fam, path=path, src="net")
        elif ne.op == "open" and path and ne.extra.get("disposition") in (2, 4, 5):  # create / overwrite
            ev = Event("open_w", t, fam, family=fam, path=path, src="net")
        if ev is None:
            return None
        d = self.rules.on_event(ev)
        if d is not None:
            d["client"] = self.clients[fam]
            d["witness"] = "network"
        return d
