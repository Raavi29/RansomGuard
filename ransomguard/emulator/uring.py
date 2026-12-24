"""A tiny io_uring writer using raw system calls (for profile P10, loophole E2).

Plain words
-----------
io_uring is a Linux feature where a program puts "please write this"
requests into a ring of memory it shares with the kernel, and the kernel does
the writes for it. Security tools that only watch the ``write()`` system call
never see these writes (ARMO showed Falco was blind to them in April 2025).
Our emulator uses it on purpose so we can test whether RansomGuard's sensor
sees them.

Python has no io_uring module, so this file sets up the rings by hand with
``syscall(2)``. Only one operation is used: IORING_OP_WRITE.
"""

from __future__ import annotations

import ctypes
import mmap
import os
import struct

SYS_IO_URING_SETUP = 425
SYS_IO_URING_ENTER = 426
IORING_OFF_SQ_RING = 0
IORING_OFF_CQ_RING = 0x8000000
IORING_OFF_SQES = 0x10000000
IORING_OP_WRITE = 23
IORING_ENTER_GETEVENTS = 1

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class _SqOff(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint32) for n in ("head", "tail", "ring_mask", "ring_entries", "flags", "dropped", "array", "resv1")] + [
        ("user_addr", ctypes.c_uint64)
    ]


class _CqOff(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint32) for n in ("head", "tail", "ring_mask", "ring_entries", "overflow", "cqes", "flags", "resv1")] + [
        ("user_addr", ctypes.c_uint64)
    ]


class _Params(ctypes.Structure):
    _fields_ = [
        ("sq_entries", ctypes.c_uint32),
        ("cq_entries", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("sq_thread_cpu", ctypes.c_uint32),
        ("sq_thread_idle", ctypes.c_uint32),
        ("features", ctypes.c_uint32),
        ("wq_fd", ctypes.c_uint32),
        ("resv", ctypes.c_uint32 * 3),
        ("sq_off", _SqOff),
        ("cq_off", _CqOff),
    ]


class UringError(OSError):
    pass


class Uring:
    def __init__(self, entries: int = 8):
        p = _Params()
        fd = _libc.syscall(SYS_IO_URING_SETUP, ctypes.c_uint(entries), ctypes.byref(p))
        if fd < 0:
            e = ctypes.get_errno()
            raise UringError(e, f"io_uring_setup failed: {os.strerror(e)}")
        self.fd = fd
        self.p = p
        self.sq = mmap.mmap(fd, p.sq_off.array + p.sq_entries * 4, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=IORING_OFF_SQ_RING)
        self.cq = mmap.mmap(fd, p.cq_off.cqes + p.cq_entries * 16, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=IORING_OFF_CQ_RING)
        self.sqes = mmap.mmap(fd, p.sq_entries * 64, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=IORING_OFF_SQES)

    def _u32(self, m: mmap.mmap, off: int) -> int:
        return struct.unpack_from("<I", m, off)[0]

    def _set_u32(self, m: mmap.mmap, off: int, v: int) -> None:
        struct.pack_into("<I", m, off, v & 0xFFFFFFFF)

    def write(self, file_fd: int, data: bytes, offset: int) -> int:
        """Submit one IORING_OP_WRITE and wait for it. Returns bytes written."""
        buf = ctypes.create_string_buffer(data, len(data))
        so = self.p.sq_off
        tail = self._u32(self.sq, so.tail)
        mask = self._u32(self.sq, so.ring_mask)
        idx = tail & mask
        sqe = struct.pack(
            "<BBHiQQIIQHHiQQ",
            IORING_OP_WRITE, 0, 0, file_fd, offset, ctypes.addressof(buf), len(data), 0, 0xC0FFEE, 0, 0, 0, 0, 0,
        )
        self.sqes[idx * 64 : idx * 64 + 64] = sqe
        self._set_u32(self.sq, so.array + idx * 4, idx)
        self._set_u32(self.sq, so.tail, tail + 1)
        ret = _libc.syscall(SYS_IO_URING_ENTER, self.fd, 1, 1, IORING_ENTER_GETEVENTS, None, 0)
        if ret < 0:
            e = ctypes.get_errno()
            raise UringError(e, f"io_uring_enter failed: {os.strerror(e)}")
        co = self.p.cq_off
        head = self._u32(self.cq, co.head)
        cmask = self._u32(self.cq, co.ring_mask)
        _user_data, res, _flags = struct.unpack_from("<QiI", self.cq, co.cqes + (head & cmask) * 16)
        self._set_u32(self.cq, co.head, head + 1)
        del buf
        if res < 0:
            raise UringError(-res, f"io_uring write failed: {os.strerror(-res)}")
        return res

    def close(self) -> None:
        for m in (self.sq, self.cq, self.sqes):
            m.close()
        os.close(self.fd)


def write_all(path_fd: int, data: bytes, chunk: int = 65536) -> None:
    ring = Uring()
    try:
        off = 0
        while off < len(data):
            n = ring.write(path_fd, data[off : off + chunk], off)
            if n <= 0:
                raise UringError(5, "short io_uring write")
            off += n
    finally:
        ring.close()
