"""Clocks (loophole T4, V5).

* Order comes from sequence numbers, never from time.
* Time inside the VM comes from CLOCK_MONOTONIC. A root user can change the
  wall clock, but not the monotonic one. eBPF's ``nsecs`` / ``bpf_ktime_get_ns``
  is the same clock, so sensor and agent times can be compared directly.
* The host's receive time is the trusted wall clock.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path


def mono_ns() -> int:
    return time.monotonic_ns()


def wall_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return "unknown-boot"
