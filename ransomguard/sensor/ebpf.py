"""eBPF sensor, Python side (milestone M1).

Plain words
-----------
This starts the kernel programs in ``bpf/sensor_sys.bt`` (through bpftrace),
reads what they print, and turns each record into an ``Event``:

* it works out full file paths (from /proc when the file is still open,
  otherwise from the name the kernel saw, marked with its quality);
* it keeps a table of which file each open file number points to;
* it tracks process families from fork events;
* it hashes each program at exec time (identity, E8);
* after a process finishes writing a file (close, msync, munmap, exit,
  io_uring), it schedules a *content probe*: read a few blocks of the file
  and measure entropy and file type. This also catches mmap writes that the
  system-call hooks cannot see as writes (E1);
* it reports events the kernel had to drop (``lost``, T5) and a heartbeat.

Only files under the watched roots (default /data) produce file events.
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from ransomguard.common import cgroups
from ransomguard.detect.entropy import high_entropy, normalised, sample_blocks
from ransomguard.detect.magic import detect_type, looks_encoded
from ransomguard.sensor.events import Event, FamilyTracker, exe_identity

SCRIPT_DIR = Path(__file__).resolve().parent / "bpf"
AT_FDCWD = -100
URING_OPS = {2: "writev", 5: "write_fixed", 23: "write", 17: "fallocate", 30: "splice", 35: "renameat",
             36: "unlinkat", 18: "openat", 28: "openat2", 55: "ftruncate"}
URING_WRITE = {2, 5, 23, 55, 17, 30}
TRUNC_MARK = ".."
PROC_FD = re.compile(r"^/proc/([^/]+)/fd/(\d+)$")


WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
O_DIRECTORY = 0o200000


def _readlink(p: str) -> str | None:
    try:
        return os.readlink(p)
    except OSError:
        return None


class EbpfSensor:
    def __init__(
        self,
        on_event: Callable[[Event], None],
        roots: list[str] | None = None,
        families: FamilyTracker | None = None,
        own_cgroup_id: int = 0,
        script: str = "sensor_sys.bt",
        probe_content: bool = True,
        bpftrace: str = "bpftrace",
    ):
        self.on_event = on_event
        self.roots = [os.path.realpath(r) for r in (roots or ["/data"])]
        self.families = families or FamilyTracker()
        self.own_cgroup_id = own_cgroup_id
        self.script = SCRIPT_DIR / script
        self.bpftrace = bpftrace
        self.proc: subprocess.Popen | None = None
        self.ready = threading.Event()
        self._stop = threading.Event()
        self.fdtab: dict[tuple[int, int], str] = {}
        self.fdnamed: dict[tuple[int, int], str] = {}  # fds whose path came from the name passed to open
        self.pending_open: dict[int, tuple[int, str]] = {}  # tid -> (dfd, path)
        self.cwdtab: dict[int, str] = {}  # pid -> working folder, from the chdir/fchdir calls seen
        self.pending_cd: dict[int, tuple[int, str]] = {}
        self.pending_ren: dict[int, list] = {}
        self.pending_unl: dict[int, tuple] = {}
        self.maps: dict[int, list[tuple[int, int, str]]] = {}  # pid -> [(addr, len, path)]
        self.uring: dict[int, dict] = {}
        self.written: dict[tuple[int, str], int] = {}  # (pid, path) -> writes seen
        self.stats = {"lines": 0, "events": 0, "lost": 0, "own_events": 0, "parse_errors": 0, "unresolved": 0}
        self.probe_content = probe_content
        self._probe_q: queue.Queue = queue.Queue(maxsize=10000)
        self._probe_recent: dict[tuple[int, str], float] = {}
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------ lifecycle
    @staticmethod
    def available() -> tuple[bool, str]:
        if os.geteuid() != 0:
            return False, "needs root"
        if shutil.which("bpftrace") is None:
            return False, "bpftrace not installed"
        if not Path("/sys/kernel/tracing/events").exists() and not Path("/sys/kernel/debug/tracing/events").exists():
            subprocess.run(["mount", "-t", "tracefs", "nodev", "/sys/kernel/tracing"], capture_output=True)
            if not Path("/sys/kernel/tracing/events").exists():
                return False, "tracefs not mounted"
        return True, "ok"

    def start(self, timeout: float = 30.0) -> None:
        env = dict(os.environ, BPFTRACE_MAX_STRLEN="200", BPFTRACE_MAX_MAP_KEYS="65536", BPFTRACE_PERF_RB_PAGES="256")
        self.proc = subprocess.Popen(
            [self.bpftrace, "-f", "json", "-B", "none", str(self.script), str(self.own_cgroup_id)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        for target in (self._read_loop, self._stderr_loop, self._probe_loop):
            t = threading.Thread(target=target, daemon=True, name=f"rg-sensor-{target.__name__}")
            t.start()
            self._threads.append(t)
        if not self.ready.wait(timeout):
            err = self.proc.stderr.read1(4096) if self.proc.poll() is not None else b""
            self.stop()
            raise RuntimeError(f"bpftrace did not start: {err.decode(errors='replace')[:400]}")

    def stop(self) -> None:
        self._stop.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    # --------------------------------------------------------------- paths
    def _inside(self, path: str | None) -> bool:
        if not path:
            return False
        return any(path == r or path.startswith(r + "/") for r in self.roots)

    def _resolve(self, pid: int, dfd: int, name: str) -> tuple[str | None, str]:
        quality = "kernel-truncated" if len(name) >= 200 and name.endswith(TRUNC_MARK) else "kernel"
        m = PROC_FD.match(name)
        if m and m.group(1) in ("self", "thread-self", str(pid)):
            # smbd reopens an O_PATH descriptor through /proc/self/fd/N; "self" is the traced
            # program, so realpath() here would follow the agent's own descriptor instead
            path = self.fdtab.get((pid, int(m.group(2)))) or _readlink(f"/proc/{pid}/fd/{m.group(2)}")
            return path, quality if path else "unresolved"
        if name.startswith("/"):
            return os.path.normpath(name), quality
        base = (self.cwdtab.get(pid) or _readlink(f"/proc/{pid}/cwd")) if dfd == AT_FDCWD else (
            self.fdtab.get((pid, dfd)) or _readlink(f"/proc/{pid}/fd/{dfd}"))
        if base is None:
            return None, "unresolved"
        return os.path.normpath(os.path.join(base, name)), quality

    def _fd_path(self, pid: int, fd: int) -> tuple[str | None, str]:
        """Which file is behind this fd?

        An open-for-writing we saw by name is the truth for that fd until it closes. /proc is read
        later, in user space: a fast program (gpg's lock files) has by then closed the fd and got
        the same number back for a file it only reads, and the write would land on the wrong file."""
        named = self.fdnamed.get((pid, fd))
        if named is not None and named == self.fdtab.get((pid, fd)):
            return named, "table"
        p = _readlink(f"/proc/{pid}/fd/{fd}")
        if p and p.startswith("/"):
            if p.endswith(" (deleted)") and not os.path.exists(p):
                p = p[: -len(" (deleted)")]
            self.fdtab[(pid, fd)] = p
            return p, "proc"
        p = self.fdtab.get((pid, fd))
        return (p, "table") if p else (None, "unresolved")

    # ------------------------------------------------------------- reading
    def _stderr_loop(self) -> None:
        assert self.proc and self.proc.stderr
        for raw in self.proc.stderr:
            line = raw.decode(errors="replace").strip()
            if "Lost" in line and "events" in line:
                n = int("".join(ch for ch in line.split("Lost")[1].split("events")[0] if ch.isdigit()) or 0)
                self._lost(n)

    def _lost(self, n: int) -> None:
        self.stats["lost"] += n
        self._emit(Event("lost", time.monotonic_ns(), count=n, src="ebpf-sys"))

    def _read_loop(self) -> None:
        assert self.proc and self.proc.stdout
        for raw in self.proc.stdout:
            if self._stop.is_set():
                break
            raw = raw.strip()
            if not raw:
                continue
            self.stats["lines"] += 1
            try:
                msg = json.loads(raw)
            except ValueError:
                self.stats["parse_errors"] += 1
                continue
            typ = msg.get("type")
            if typ == "lost_events":
                self._lost(int(msg.get("data", {}).get("events", 0)))
                continue
            if typ != "printf":
                continue
            data = msg["data"]
            if data.endswith("\n"):
                data = data[:-1]
            try:
                self._handle(data)
            except Exception:  # noqa: BLE001 - one bad record must not stop the sensor
                self.stats["parse_errors"] += 1

    def _emit(self, ev: Event) -> None:
        if ev.family is None and ev.pid:
            ev.family = self.families.family_of(ev.pid)
        self.stats["events"] += 1
        self.on_event(ev)

    def _handle(self, data: str) -> None:  # noqa: C901 - a flat dispatcher reads best
        kind, _, rest = data.partition("\t")
        if kind == "READY":
            self.ready.set()
            return
        if kind == "HB":
            t, own = rest.split("\t")
            self.stats["own_events"] = int(own)
            self._emit(Event("sensor_heartbeat", int(t), extra={"own_events": int(own), "lost_total": self.stats["lost"],
                                                                "events": self.stats["events"]}))
            return
        f = rest.split("\t")
        pid, tid, t = int(f[0]), int(f[1]), int(f[2])

        if kind == "OA":
            dfd, name = int(f[3]), "\t".join(f[4:])
            self.pending_open[tid] = (dfd, name)
        elif kind == "OX":
            uid, ret, flags = int(f[3]), int(f[4]), int(f[5])
            dfd, name = self.pending_open.pop(tid, (AT_FDCWD, ""))
            if ret < 0:
                return
            # The name the program passed is the truth for THIS open. /proc/<pid>/fd/<ret> is read
            # later, in user space: by then the fd may be closed (mmap-then-close, P9) or already
            # reused by the next open, and the table may still hold the previous file under the
            # same fd number. Use /proc only when the name is missing or was cut by the kernel probe.
            named, qn = self._resolve(pid, dfd, name) if name else (None, "unresolved")
            if named is not None and qn != "kernel-truncated":
                path, q = os.path.realpath(named), qn
            else:
                live = _readlink(f"/proc/{pid}/fd/{ret}")
                path, q = (live, "proc") if live and live.startswith("/") else (named, qn)
            self.fdnamed.pop((pid, ret), None)
            if path:
                self.fdtab[(pid, ret)] = path
                if q == "kernel":
                    self.fdnamed[(pid, ret)] = path
            else:
                self.fdtab.pop((pid, ret), None)
            if not flags & WRITE_OPEN_FLAGS or flags & O_DIRECTORY:
                return  # read-only, O_PATH or folder open: only the descriptor's path matters
            if self._inside(path):
                self._emit(Event("open_w", t, pid, tid, uid=uid, path=path, fd=ret, quality=q, extra={"flags": flags}))
        elif kind == "CD":
            self.pending_cd[tid] = (int(f[3]), "\t".join(f[4:]))
        elif kind == "CX":
            fd, name = self.pending_cd.pop(tid, (-1, ""))
            if int(f[3]) != 0:
                return
            path = self._resolve(pid, AT_FDCWD, name)[0] if fd < 0 else self.fdtab.get((pid, fd))
            path = path or _readlink(f"/proc/{pid}/cwd")
            if path:
                self.cwdtab[pid] = os.path.realpath(path)
        elif kind == "W":
            fd, n = int(f[3]), int(f[4])
            path, q = self._fd_path(pid, fd)
            if self._inside(path):
                self.written[(pid, path)] = self.written.get((pid, path), 0) + 1
                self._emit(Event("write", t, pid, tid, path=path, fd=fd, nbytes=n if n >= 0 else None, quality=q))
            elif path is None:
                self.stats["unresolved"] += 1
        elif kind == "C":
            fd, cnt, nbytes = int(f[3]), int(f[4]), int(f[5])
            path = self.fdtab.pop((pid, fd), None)
            self.fdnamed.pop((pid, fd), None)
            if self._inside(path):
                self._emit(Event("close_w", t, pid, tid, path=path, fd=fd, nbytes=nbytes, count=cnt, quality="table"))
                self._schedule_probe(pid, path, t)
        elif kind in ("TF", "FA"):
            fd = int(f[3])
            path, q = self._fd_path(pid, fd)
            if self._inside(path):
                typ = "truncate" if kind == "TF" else "fallocate"
                extra = {"length": int(f[4])} if kind == "TF" else {"mode": int(f[4]), "len": int(f[5])}
                self._emit(Event(typ, t, pid, tid, path=path, fd=fd, quality=q, extra=extra))
                self._schedule_probe(pid, path, t)
        elif kind == "T":
            length, name = int(f[3]), "\t".join(f[4:])
            path, q = self._resolve(pid, AT_FDCWD, name)
            if self._inside(path):
                self._emit(Event("truncate", t, pid, tid, path=path, quality=q, extra={"length": length}))
                self._schedule_probe(pid, path, t)
        elif kind in ("CF", "SP", "SF"):
            fd_out, fd_in, n = int(f[3]), int(f[4]), int(f[5])
            path, q = self._fd_path(pid, fd_out)
            if self._inside(path):
                typ = {"CF": "copy_range", "SP": "splice", "SF": "sendfile"}[kind]
                self._emit(Event(typ, t, pid, tid, path=path, fd=fd_out, nbytes=n, quality=q))
                self.written[(pid, path)] = self.written.get((pid, path), 0) + 1
        elif kind == "RA":
            self.pending_ren[tid] = [(int(f[3]), "\t".join(f[4:]))]
        elif kind == "RB":
            self.pending_ren.setdefault(tid, []).append((int(f[3]), "\t".join(f[4:])))
        elif kind == "RX":
            parts = self.pending_ren.pop(tid, [])
            if int(f[3]) != 0 or len(parts) != 2:
                return
            old, q1 = self._resolve(pid, *parts[0])
            new, q2 = self._resolve(pid, *parts[1])
            if self._inside(old) or self._inside(new):
                self._emit(Event("rename", t, pid, tid, path=old, path2=new, quality=min(q1, q2)))
                for (p, fd), v in list(self.fdtab.items()):
                    if v == old:
                        self.fdtab[(p, fd)] = new
                        if (p, fd) in self.fdnamed:
                            self.fdnamed[(p, fd)] = new
                if self._inside(new):
                    self._schedule_probe(pid, new, t)
        elif kind == "U":
            dfd, flag, name = int(f[3]), int(f[4]), "\t".join(f[5:])
            self.pending_unl[tid] = (dfd, flag, name)
        elif kind == "UX":
            dfd, flag, name = self.pending_unl.pop(tid, (AT_FDCWD, 0, ""))
            if int(f[3]) != 0:
                return
            path, q = self._resolve(pid, dfd, name)
            if self._inside(path):
                self._emit(Event("rmdir" if flag & 0x200 else "unlink", t, pid, tid, path=path, quality=q))
        elif kind == "M":
            fd, length, addr = int(f[3]), int(f[4]), int(f[5])
            path, q = self._fd_path(pid, fd)
            if self._inside(path) and addr < 2**63:
                self.maps.setdefault(pid, []).append((addr, length, path))
                self._emit(Event("mmap_w", t, pid, tid, path=path, fd=fd, nbytes=length, quality=q))
        elif kind in ("MS", "MU"):
            addr, length = int(f[3]), int(f[4])
            for a, ln, path in list(self.maps.get(pid, [])):
                if a <= addr < a + ln or addr <= a < addr + length:
                    self._emit(Event("msync" if kind == "MS" else "munmap_w", t, pid, tid, path=path, quality="table"))
                    self._schedule_probe(pid, path, t)
                    if kind == "MU":
                        self.maps[pid].remove((a, ln, path))
        elif kind in ("IU", "IF"):
            req = int(f[4])
            ent = self.uring.setdefault(req, {"t": t, "pid": pid, "tid": tid})
            if kind == "IU":
                ent["op"] = int(f[3])
            else:
                ent["fd"] = int(f[3])
            if "op" in ent and ("fd" in ent or ent["op"] in (35, 36)):
                self.uring.pop(req, None)
                op = ent["op"]
                path, q = self._fd_path(pid, ent["fd"]) if "fd" in ent else (None, "unresolved")
                if self._inside(path) or op in (35, 36):
                    typ = "uring_write" if op in URING_WRITE else "uring_op"
                    self._emit(Event(typ, ent["t"], pid, tid, path=path, fd=ent.get("fd"), quality=q,
                                     extra={"op": URING_OPS.get(op, str(op))}))
                    if typ == "uring_write" and path:
                        self.written[(pid, path)] = self.written.get((pid, path), 0) + 1
                        self._schedule_probe(pid, path, t, delay=0.05)
            if len(self.uring) > 5000:
                self.uring.clear()
        elif kind == "F":
            child, uid = int(f[3]), int(f[4])
            fam = self.families.on_fork(pid, child)
            self._emit(Event("fork", t, pid, tid, family=fam, uid=uid, extra={"child": child}))
        elif kind == "X":
            uid, name = int(f[3]), "\t".join(f[4:])
            ident = exe_identity(pid)
            self._emit(Event("exec", t, pid, tid, uid=uid, path=name, quality="kernel", extra=ident))
        elif kind == "E":
            for _a, _ln, path in self.maps.pop(pid, []):
                self._schedule_probe(pid, path, t)
            for (p, path) in [k for k in self.written if k[0] == pid]:
                self._schedule_probe(pid, path, t)
                self.written.pop((p, path), None)
            for k in [k for k in self.fdtab if k[0] == pid]:
                self.fdtab.pop(k, None)
                self.fdnamed.pop(k, None)
            self._emit(Event("exit", t, pid, tid))
        elif kind == "PN":
            self._emit(Event("rename_self", t, pid, tid, path="\t".join(f[3:]), quality="kernel"))
        elif kind == "CLK":
            self._emit(Event("clock_change", t, pid, tid))
        elif kind == "K":
            self._emit(Event("signal", t, pid, tid, extra={"target": int(f[3]), "sig": int(f[4])}))

    # -------------------------------------------------------- content probe
    def _schedule_probe(self, pid: int, path: str, t: int, delay: float = 0.0) -> None:
        if not self.probe_content:
            return
        key = (self.families.family_of(pid), path)
        now = time.monotonic()
        if now - self._probe_recent.get(key, 0) < 0.2:
            return
        self._probe_recent[key] = now
        try:
            self._probe_q.put_nowait((now + delay, pid, path, t))
        except queue.Full:
            self.stats["lost"] += 1

    def _probe_loop(self) -> None:
        while not self._stop.is_set():
            try:
                due, pid, path, t = self._probe_q.get(timeout=0.2)
            except queue.Empty:
                continue
            wait = due - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._emit(probe_file(path, pid, t, self.families.family_of(pid)))


def probe_file(path: str, pid: int, t: int, family: int | None, src: str = "ebpf-sys") -> Event:
    """Read a few blocks of a file and describe its content (entropy, type)."""
    extra: dict = {}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NOATIME", 0))
    except PermissionError:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        return Event("content", t, pid, family=family, path=path, src=src, extra={"error": exc.strerror or "gone"})
    try:
        with os.fdopen(fd, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            samples = sample_blocks(fh, size)
            head = samples[0][:512] if samples else b""
    except OSError as exc:
        return Event("content", t, pid, family=family, path=path, src=src, extra={"error": exc.strerror or "read"})
    ents = [round(normalised(s), 4) for s in samples]
    extra.update(size=size, ent=ents, high=high_entropy(samples), type=detect_type(head, Path(path).suffix),
                 encoded=looks_encoded(head))
    return Event("content", t, pid, family=family, path=path, src=src, quality="proc", extra=extra)


def start_with_own_cgroup(on_event, roots, families=None, **kw) -> EbpfSensor:
    """Move this process into RansomGuard's tools cgroup, then start the sensor."""
    own = 0
    if cgroups.available():
        own = cgroups.cgroup_id(cgroups.own_group())
    s = EbpfSensor(on_event, roots, families, own_cgroup_id=own, **kw)
    s.start()
    return s
