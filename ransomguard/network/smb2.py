"""Read SMB2/3 file operations out of a packet capture (network witness, core part).

Plain words
-----------
When a laptop opens a file on a file server, the request travels over the
network as SMB2 messages: CREATE (open, with the file name), READ, WRITE
(with the data), SET_INFO (rename, delete) and CLOSE. This module reads a
packet capture (pcap, as written by tcpdump), puts the TCP byte streams back
together, cuts them into SMB2 messages and turns each into a small
``NetEvent``: who (client address, session), what (open/read/write/rename/
delete/close), which file, how many bytes, and, for writes, how random the
written data looks.

If SMB3 encryption is on, the messages are wrapped in an encrypted "transform
header" (it starts with ``\\xfdSMB``). Then only the size and the session are
visible; the event says ``encrypted`` and nothing else. That is the honest
limit of a network witness, and the study measures it (encryption on/off).

Only plain Ethernet/loopback, IPv4/IPv6, TCP and NetBIOS session framing are
handled: enough for the lab bridge and this machine's loopback. Packets are
assumed to arrive mostly in order (retransmitted bytes are skipped by
sequence number).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

from ransomguard.detect.entropy import normalised

SMB2_MAGIC = b"\xfeSMB"
SMB3_TRANSFORM = b"\xfdSMB"
SMB1_MAGIC = b"\xffSMB"
CMD = {0: "negotiate", 1: "session_setup", 2: "logoff", 3: "tree_connect", 4: "tree_disconnect", 5: "create",
       6: "close", 7: "flush", 8: "read", 9: "write", 10: "lock", 11: "ioctl", 12: "cancel", 13: "echo",
       14: "query_directory", 15: "change_notify", 16: "query_info", 17: "set_info", 18: "oplock_break"}
RELATED_FID = b"\xff" * 16
FILE_DELETE_ON_CLOSE = 0x00001000


@dataclass
class NetEvent:
    t: float  # capture time, seconds since the epoch (capture clock)
    client: str  # "ip:port" of the SMB client
    server: str
    op: str  # open | read | write | rename | delete | close | encrypted | other
    session: int = 0
    path: str | None = None
    path2: str | None = None  # rename target
    nbytes: int = 0
    offset: int = 0
    ent: float | None = None  # normalised entropy of the written data (writes only)
    status: int | None = None
    extra: dict = field(default_factory=dict)

    def to_body(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if v not in (None, {}, "")}
        return d


# ------------------------------------------------------------------ pcap
def read_pcap(f: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    """Yield (time, linktype, frame) from a classic pcap stream (also from a pipe)."""
    hdr = f.read(24)
    if len(hdr) < 24:
        return
    magic = hdr[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("not a classic pcap file (pcapng is not supported; use tcpdump -w)")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", hdr[20:24])[0]
    while True:
        rh = f.read(16)
        if len(rh) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rh)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield sec + frac / (1e9 if nano else 1e6), linktype, data


def _ip_tcp(linktype: int, frame: bytes):
    if linktype == 1:  # Ethernet (Linux loopback uses it too)
        if len(frame) < 14:
            return None
        eth = struct.unpack("!H", frame[12:14])[0]
        off = 14
        if eth == 0x8100:
            eth = struct.unpack("!H", frame[16:18])[0]
            off = 18
    elif linktype == 113:  # Linux cooked capture
        eth = struct.unpack("!H", frame[14:16])[0]
        off = 16
    elif linktype == 276:  # Linux cooked v2
        eth = struct.unpack("!H", frame[0:2])[0]
        off = 20
    elif linktype in (0, 108):  # BSD loopback
        fam = struct.unpack("<I", frame[:4])[0]
        eth = 0x0800 if fam == 2 else 0x86DD
        off = 4
    elif linktype == 101:  # raw IP
        eth = 0x0800 if frame[0] >> 4 == 4 else 0x86DD
        off = 0
    else:
        return None
    if eth == 0x0800:
        ihl = (frame[off] & 0x0F) * 4
        if frame[off + 9] != 6:
            return None
        src = ".".join(str(b) for b in frame[off + 12 : off + 16])
        dst = ".".join(str(b) for b in frame[off + 16 : off + 20])
        tot = struct.unpack("!H", frame[off + 2 : off + 4])[0]
        tcp = off + ihl
        end = off + tot
    elif eth == 0x86DD:
        if frame[off + 6] != 6:
            return None
        import ipaddress

        src = str(ipaddress.IPv6Address(frame[off + 8 : off + 24]))
        dst = str(ipaddress.IPv6Address(frame[off + 24 : off + 40]))
        plen = struct.unpack("!H", frame[off + 4 : off + 6])[0]
        tcp = off + 40
        end = tcp + plen
    else:
        return None
    sport, dport, seq = struct.unpack("!HHI", frame[tcp : tcp + 8])
    doff = (frame[tcp + 12] >> 4) * 4
    flags = frame[tcp + 13]
    payload = frame[tcp + doff : end]
    return src, sport, dst, dport, seq, flags, payload


# ------------------------------------------------------------- streams
class _Stream:
    def __init__(self):
        self.next_seq: int | None = None
        self.buf = bytearray()
        self.pending: dict[int, bytes] = {}

    def feed(self, seq: int, flags: int, data: bytes) -> None:
        if flags & 0x02:  # SYN
            self.next_seq = (seq + 1) & 0xFFFFFFFF
            return
        if not data:
            return
        if self.next_seq is None:
            self.next_seq = seq  # joined mid-stream: start here
        delta = (seq - self.next_seq) & 0xFFFFFFFF
        if delta == 0:
            self.buf += data
            self.next_seq = (seq + len(data)) & 0xFFFFFFFF
            while self.next_seq in self.pending:
                d = self.pending.pop(self.next_seq)
                self.buf += d
                self.next_seq = (self.next_seq + len(d)) & 0xFFFFFFFF
        elif delta < 0x80000000:  # a gap: keep for later (bounded)
            if len(self.pending) < 4096:
                self.pending[seq] = data
        else:  # old data (retransmission): keep only the new tail
            overlap = (self.next_seq - seq) & 0xFFFFFFFF
            if overlap < len(data):
                self.feed(self.next_seq, 0, data[overlap:])


class SMB2Parser:
    """Feed it packets; it yields NetEvents. Keeps file-id -> name tables per connection."""

    def __init__(self, server_ports: tuple[int, ...] = (445,), keep_write_sample: int = 4096):
        self.ports = set(server_ports)
        self.streams: dict[tuple, _Stream] = {}
        self.pending_create: dict[tuple, dict] = {}  # (conn, msg_id) -> {path, disposition, options}
        self.fid_name: dict[tuple, str] = {}  # (conn, fid) -> path
        self.last_create_req: dict[tuple, str] = {}  # conn -> path of the last create request (compound requests)
        self.pending_close_delete: set = set()
        self.sample = keep_write_sample
        self.stats = {"frames": 0, "smb2": 0, "encrypted": 0, "smb1": 0, "bad": 0}

    def feed_frame(self, t: float, linktype: int, frame: bytes) -> list[NetEvent]:
        self.stats["frames"] += 1
        p = _ip_tcp(linktype, frame)
        if p is None:
            return []
        src, sport, dst, dport, seq, flags, payload = p
        if dport in self.ports:
            to_server, client, server = True, f"{src}:{sport}", f"{dst}:{dport}"
        elif sport in self.ports:
            to_server, client, server = False, f"{dst}:{dport}", f"{src}:{sport}"
        else:
            return []
        key = (client, server, to_server)
        st = self.streams.setdefault(key, _Stream())
        st.feed(seq, flags, payload)
        return self._drain(t, st, client, server, to_server)

    def _drain(self, t, st: _Stream, client, server, to_server) -> list[NetEvent]:
        out = []
        while len(st.buf) >= 4:
            if st.buf[0] != 0:  # NetBIOS session message type must be 0
                self.stats["bad"] += 1
                st.buf.clear()
                break
            n = int.from_bytes(st.buf[1:4], "big")
            if len(st.buf) < 4 + n:
                break
            msg = bytes(st.buf[4 : 4 + n])
            del st.buf[: 4 + n]
            out.extend(self._message(t, msg, client, server, to_server))
        return out

    def _message(self, t, msg: bytes, client, server, to_server) -> list[NetEvent]:
        if msg[:4] == SMB3_TRANSFORM:
            self.stats["encrypted"] += 1
            sess = struct.unpack("<Q", msg[44:52])[0] if len(msg) >= 52 else 0
            size = struct.unpack("<I", msg[36:40])[0] if len(msg) >= 40 else len(msg)
            return [NetEvent(t, client, server, "encrypted", session=sess, nbytes=size,
                             extra={"to_server": to_server})]
        if msg[:4] == SMB1_MAGIC:
            self.stats["smb1"] += 1
            return []
        out = []
        off = 0
        conn = (client, server)
        while off + 64 <= len(msg) and msg[off : off + 4] == SMB2_MAGIC:
            h = msg[off:]
            status, cmd = struct.unpack("<IH", h[8:14])
            flags, nxt, msg_id = struct.unpack("<IIQ", h[16:32])
            sess = struct.unpack("<Q", h[40:48])[0]
            resp = bool(flags & 1)
            body = h[64 : (nxt if nxt else len(h))]
            self.stats["smb2"] += 1
            try:
                ev = self._command(t, conn, client, server, cmd, resp, status, msg_id, sess, h, body)
            except (struct.error, IndexError, UnicodeDecodeError):
                ev = None
                self.stats["bad"] += 1
            if ev is not None:
                out.append(ev)
            if not nxt:
                break
            off += nxt
        return out

    def _key(self, conn, fid: bytes):
        """File id -> (table key, path). In a compound request the later parts say
        "the file from the create just before" (all-ones id)."""
        if fid == RELATED_FID:
            path = self.last_create_req.get(conn)
            return ("rel", path), path
        return fid, self.fid_name.get((conn, fid))

    def _command(self, t, conn, client, server, cmd, resp, status, msg_id, sess, h, body) -> NetEvent | None:
        name = CMD.get(cmd, str(cmd))
        if name == "create":
            if not resp:
                disp, opts = struct.unpack("<II", body[36:44])
                noff, nlen = struct.unpack("<HH", body[44:48])
                path = h[noff : noff + nlen].decode("utf-16-le", "replace").replace("\\", "/")
                self.pending_create[(conn, msg_id)] = {"path": path, "disposition": disp, "options": opts}
                self.last_create_req[conn] = path
                if opts & FILE_DELETE_ON_CLOSE:
                    self.pending_close_delete.add((conn, ("rel", path)))
                return None
            req = self.pending_create.pop((conn, msg_id), None)
            if req is None or status != 0:
                return None
            action = struct.unpack("<I", body[4:8])[0]
            size = struct.unpack("<Q", body[48:56])[0]
            fid = body[64:80]
            self.fid_name[(conn, fid)] = req["path"]
            if (conn, ("rel", req["path"])) in self.pending_close_delete:
                self.pending_close_delete.add((conn, fid))
            return NetEvent(t, client, server, "open", session=sess, path=req["path"], nbytes=size,
                            extra={"disposition": req["disposition"], "action": action})
        if name == "write" and not resp:
            doff, length, offset = struct.unpack("<HIQ", body[2:16])
            _k, path = self._key(conn, body[16:32])
            data = h[doff : doff + min(length, self.sample)]
            ent = round(normalised(data), 4) if len(data) >= 256 else None
            return NetEvent(t, client, server, "write", session=sess, path=path, nbytes=length, offset=offset, ent=ent)
        if name == "read" and not resp:
            length, offset = struct.unpack("<IQ", body[4:16])
            _k, path = self._key(conn, body[16:32])
            return NetEvent(t, client, server, "read", session=sess, path=path, nbytes=length, offset=offset)
        if name == "set_info" and not resp:
            info_type, cls, blen, boff = body[2], body[3], *struct.unpack("<IH", body[4:10])
            key, path = self._key(conn, body[16:32])
            buf = h[boff : boff + blen]
            if info_type == 1 and cls == 10:  # FileRenameInformation
                nlen = struct.unpack("<I", buf[16:20])[0]
                new = buf[20 : 20 + nlen].decode("utf-16-le", "replace").replace("\\", "/")
                if path and not isinstance(key, tuple):
                    self.fid_name[(conn, key)] = new
                return NetEvent(t, client, server, "rename", session=sess, path=path, path2=new)
            if info_type == 1 and cls in (13, 64):  # FileDispositionInformation(Ex)
                if buf and buf[0] & 1:
                    self.pending_close_delete.add((conn, key))
                return None
            return None
        if name == "close" and not resp:
            key, path = self._key(conn, body[8:24])
            if not isinstance(key, tuple):
                self.fid_name.pop((conn, key), None)
            if (conn, key) in self.pending_close_delete:
                self.pending_close_delete.discard((conn, key))
                return NetEvent(t, client, server, "delete", session=sess, path=path)
            return NetEvent(t, client, server, "close", session=sess, path=path)
        if name in ("session_setup", "tree_connect", "logoff") and resp:
            return NetEvent(t, client, server, name, session=sess, status=status)
        return None


def parse_pcap_file(path: str, server_ports=(445,)) -> list[NetEvent]:
    p = SMB2Parser(tuple(server_ports))
    out: list[NetEvent] = []
    with open(path, "rb") as f:
        for t, lt, fr in read_pcap(f):
            out.extend(p.feed_frame(t, lt, fr))
    return out
