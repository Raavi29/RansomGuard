"""Evidence collection while the suspect is frozen (milestone M5, loopholes C1 to C5).

Plain words
-----------
RFC 3227 says: collect the evidence that disappears fastest first ("order of
volatility"). So, with the family frozen, we first record each process's
facts from /proc: command line, environment, memory map, open files, current
folder, the program's hash, its cgroup. Optionally we copy its writable
memory (a "memory dump"), capped in size. Only then do we hash files, and we
read them from the read-only incident snapshot, never from the live folder.

Attacker-controlled text (command lines, environment, file names) is stored
as exact bytes in base64 plus a safe display copy (T7, L2).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from ransomguard.common.encoding import field
from ransomguard.detect.magic import detect_type

MAPS_RE = re.compile(rb"^([0-9a-f]+)-([0-9a-f]+) (\S{4}) \S+ \S+ \d+\s*(.*)$")


def _read(path: str, limit: int = 1 << 20) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return None


def process_facts(pid: int) -> dict:
    base = f"/proc/{pid}"
    facts: dict = {"pid": pid}
    if not os.path.exists(base):
        facts["gone"] = True
        return facts
    raw_cmd = _read(f"{base}/cmdline") or b""
    facts["cmdline"] = [field(a) for a in raw_cmd.split(b"\0") if a]
    env = _read(f"{base}/environ") or b""
    facts["environ"] = [field(a) for a in env.split(b"\0") if a]
    facts["status"] = field(_read(f"{base}/status") or b"")
    facts["stat"] = field(_read(f"{base}/stat") or b"")
    facts["cgroup"] = field(_read(f"{base}/cgroup") or b"")
    for name in ("exe", "cwd", "root"):
        try:
            facts[name] = field(os.readlink(f"{base}/{name}"))
        except OSError as exc:
            facts[name + "_error"] = exc.strerror
    try:
        h = hashlib.sha256()
        with open(f"{base}/exe", "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        facts["exe_sha256"] = h.hexdigest()
    except OSError as exc:
        facts["exe_sha256_error"] = exc.strerror
    fds = []
    try:
        for fd in sorted(os.listdir(f"{base}/fd"), key=int):
            try:
                fds.append({"fd": int(fd), "target": field(os.readlink(f"{base}/fd/{fd}"))})
            except OSError:
                pass
    except OSError:
        pass
    facts["fds"] = fds
    socks = _sockets(pid, [f["target"]["show"] for f in fds])
    if socks:
        facts["sockets"] = socks  # e.g. the SMB client address of a file-server process
    facts["maps"] = field(_read(f"{base}/maps") or b"")
    return facts


def _addr(hexaddr: str) -> str:
    ip, port = hexaddr.split(":")
    port = int(port, 16)
    raw = bytes.fromhex(ip)
    if len(raw) == 4:
        return f"{'.'.join(str(b) for b in raw[::-1])}:{port}"
    words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
    import ipaddress

    return f"[{ipaddress.IPv6Address(b''.join(words))}]:{port}"


def _sockets(pid: int, targets: list[str]) -> list[dict]:
    """Resolve socket:[inode] file descriptors to TCP addresses (from the process's own net namespace)."""
    inodes = {t[8:-1] for t in targets if t.startswith("socket:[")}
    if not inodes:
        return []
    out = []
    for proto in ("tcp", "tcp6"):
        data = _read(f"/proc/{pid}/net/{proto}") or b""
        for line in data.decode(errors="replace").splitlines()[1:]:
            parts = line.split()
            if len(parts) > 9 and parts[9] in inodes:
                try:
                    out.append({"proto": proto, "local": _addr(parts[1]), "remote": _addr(parts[2]), "inode": parts[9]})
                except ValueError:
                    pass
    return out


def memory_dump(pid: int, cap_bytes: int = 64 * 1024 * 1024) -> tuple[bytes, list[dict]]:
    """Copy writable private regions (heap, stack, anonymous memory), capped."""
    maps = _read(f"/proc/{pid}/maps") or b""
    chunks, index, total = [], [], 0
    try:
        mem = open(f"/proc/{pid}/mem", "rb", buffering=0)
    except OSError as exc:
        return b"", [{"error": exc.strerror}]
    with mem:
        for line in maps.splitlines():
            m = MAPS_RE.match(line)
            if not m:
                continue
            start, end, perms, name = int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4)
            if not perms.startswith(b"rw") or perms[3:4] != b"p":
                continue
            if name.startswith(b"[v") or name.startswith(b"/dev/"):
                continue
            size = end - start
            if total + size > cap_bytes:
                index.append({"start": hex(start), "size": size, "skipped": "cap"})
                continue
            try:
                mem.seek(start)
                data = mem.read(size)
            except (OSError, OverflowError, ValueError):
                index.append({"start": hex(start), "size": size, "skipped": "unreadable"})
                continue
            index.append({"start": hex(start), "size": len(data), "offset": total, "name": field(name)})
            chunks.append(data)
            total += len(data)
    return b"".join(chunks), index


def hash_from_snapshot(snap_root: Path, data_root: Path, live_paths: list[str], cap_files: int = 100000) -> dict:
    """Hash files as they are in the incident snapshot. Never follows links (C1)."""
    out: dict[str, dict] = {}
    skipped = []
    for i, live in enumerate(sorted(set(live_paths))):
        rel = os.path.relpath(live, data_root)
        if rel.startswith(".."):
            continue
        if i >= cap_files:
            skipped.append(rel)
            continue
        p = snap_root / rel
        try:
            st = os.lstat(p)
        except OSError:
            out[rel] = {"status": "absent_in_snapshot"}
            continue
        if stat.S_ISLNK(st.st_mode):
            out[rel] = {"status": "symlink", "target": field(os.readlink(p))}
            continue
        if not stat.S_ISREG(st.st_mode):
            out[rel] = {"status": "not_a_regular_file"}
            continue
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
            h = hashlib.sha256()
            with os.fdopen(fd, "rb") as f:
                head = f.read(4096)
                h.update(head)
                for b in iter(lambda: f.read(1 << 20), b""):
                    h.update(b)
            out[rel] = {"sha256": h.hexdigest(), "size": st.st_size, "type": detect_type(head, p.suffix),
                        "links": st.st_nlink, "name": field(rel)}
        except OSError as exc:
            out[rel] = {"status": "unreadable", "error": exc.strerror}
    return {"files": out, "skipped_by_cap": skipped}
