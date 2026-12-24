"""fanotify sensor (a comparison point and a fallback when eBPF is not allowed).

Plain words
-----------
fanotify is a kernel notification system like inotify, but it tells you the
process number that changed the file and hands you an open handle to it.
It still does not report writes made through a shared mmap, the same blind
spot inotify has. It needs root (CAP_SYS_ADMIN). We watch the whole
filesystem that holds each root and keep only events under the roots.
"""

from __future__ import annotations

import ctypes
import os
import select
import struct
import threading
import time
from typing import Callable

from ransomguard.sensor.events import Event, FamilyTracker

FAN_CLOEXEC = 0x1
FAN_NONBLOCK = 0x2
FAN_CLASS_NOTIF = 0x0
FAN_MARK_ADD = 0x1
FAN_MARK_FILESYSTEM = 0x100
FAN_MARK_MOUNT = 0x10
FAN_MODIFY = 0x2
FAN_CLOSE_WRITE = 0x8
FAN_Q_OVERFLOW = 0x4000
AT_FDCWD = -100
META = struct.Struct("=IBBHQii")

_libc = ctypes.CDLL(None, use_errno=True)
_libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
_libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]


class FanotifySensor:
    def __init__(self, on_event: Callable[[Event], None], roots: list[str], families: FamilyTracker | None = None,
                 ignore_pids: set[int] | None = None):
        self.on_event = on_event
        self.roots = [os.path.realpath(r) for r in roots]
        self.families = families or FamilyTracker()
        self.ignore = set(ignore_pids or {os.getpid()})
        self.fd = -1
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.stats = {"events": 0, "overflow": 0}

    def start(self) -> None:
        fd = _libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | os.O_LARGEFILE)
        if fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_init: {os.strerror(e)}")
        self.fd = fd
        for r in self.roots:
            for how in (FAN_MARK_FILESYSTEM, FAN_MARK_MOUNT):
                if _libc.fanotify_mark(fd, FAN_MARK_ADD | how, FAN_MODIFY | FAN_CLOSE_WRITE, AT_FDCWD, r.encode()) == 0:
                    break
            else:
                e = ctypes.get_errno()
                raise OSError(e, f"fanotify_mark {r}: {os.strerror(e)}")
        self._thread = threading.Thread(target=self._loop, daemon=True, name="rg-fanotify")
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            r, _, _ = select.select([self.fd], [], [], 0.2)
            if not r:
                continue
            try:
                buf = os.read(self.fd, 65536)
            except BlockingIOError:
                continue
            off = 0
            while off + META.size <= len(buf):
                event_len, _v, _r, _ml, mask, efd, pid = META.unpack_from(buf, off)
                off += event_len
                t = time.monotonic_ns()
                if mask & FAN_Q_OVERFLOW:
                    self.stats["overflow"] += 1
                    self.on_event(Event("lost", t, src="fanotify", count=1))
                    continue
                path = None
                if efd >= 0:
                    try:
                        path = os.readlink(f"/proc/self/fd/{efd}")
                    except OSError:
                        pass
                    os.close(efd)
                if pid in self.ignore or not path or not any(path == r or path.startswith(r + "/") for r in self.roots):
                    continue
                typ = "close_w" if mask & FAN_CLOSE_WRITE else "write"
                self.stats["events"] += 1
                self.on_event(Event(typ, t, pid, family=self.families.family_of(pid), path=path, src="fanotify"))

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(2)
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1
