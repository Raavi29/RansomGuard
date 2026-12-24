"""Read Zeek's ``smb_files.log`` (lab) and cross-check it with our own SMB parser.

Plain words
-----------
In the lab, Zeek (a well-known network monitor) also listens on the bridge.
Its logs are sealed into the network package as extra evidence, and this
module turns ``smb_files.log`` lines into the same ``NetEvent`` shape so the
two can be compared: if Zeek and our parser disagree on how many files a
client wrote, renamed or deleted, that is reported, not hidden.

Zeek does not log the written bytes, so it cannot tell random-looking data
from text; it is a witness of *what* happened to which file, not of content.

Field names checked on 17 Dec 2026 against the Zeek 8.0 docs (SMB::FileInfo:
ts, uid, id, fuid, action, path, name, size, prev_name, times; actions
SMB::FILE_READ/WRITE/OPEN/CLOSE/DELETE/RENAME/SET_ATTRIBUTE). Still to do in
the lab: run Zeek on a real capture and compare with this parser.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from ransomguard.network.smb2 import NetEvent

ACTIONS = {"SMB::FILE_READ": "read", "SMB::FILE_WRITE": "write", "SMB::FILE_OPEN": "open", "SMB::FILE_CLOSE": "close",
           "SMB::FILE_DELETE": "delete", "SMB::FILE_RENAME": "rename", "SMB::FILE_SET_ATTRIBUTE": "set_attribute"}


def _rows(path: Path):
    text = path.read_text(errors="replace")
    if text.lstrip().startswith("{"):
        for line in text.splitlines():
            if line.strip():
                yield json.loads(line)
        return
    fields = None
    for line in text.splitlines():  # Zeek TSV format
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#") or not line.strip() or fields is None:
            continue
        else:
            yield {k: (None if v in ("-", "(empty)") else v) for k, v in zip(fields, line.split("\t"))}


def read_smb_files(path: str | Path) -> list[NetEvent]:
    out = []
    for r in _rows(Path(path)):
        op = ACTIONS.get(r.get("action") or "", "other")
        name = (r.get("name") or "").replace("\\", "/")
        prev = (r.get("prev_name") or "").replace("\\", "/") or None
        ev = NetEvent(float(r.get("ts") or 0), f"{r.get('id.orig_h')}:{r.get('id.orig_p')}",
                      f"{r.get('id.resp_h')}:{r.get('id.resp_p')}", op, path=prev if op == "rename" and prev else name,
                      path2=name if op == "rename" else None, nbytes=int(r.get("size") or 0),
                      extra={"zeek_uid": r.get("uid"), "share": r.get("path")})
        out.append(ev)
    return out


def cross_check(zeek: list[NetEvent], ours: list[NetEvent]) -> dict:
    """Per client IP and operation: how many distinct files each source saw."""

    def count(evs):
        c = Counter()
        seen = set()
        for e in evs:
            if e.op in ("write", "rename", "delete") and e.path:
                key = (e.client.rsplit(":", 1)[0], e.op, e.path)
                if key not in seen:
                    seen.add(key)
                    c[(key[0], e.op)] += 1
        return c

    z, o = count(zeek), count(ours)
    rows = [{"client": k[0], "op": k[1], "zeek": z.get(k, 0), "ours": o.get(k, 0)} for k in sorted(set(z) | set(o))]
    return {"rows": rows, "agree": all(r["zeek"] == r["ours"] for r in rows)}
