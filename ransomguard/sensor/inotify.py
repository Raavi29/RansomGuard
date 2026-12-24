"""inotify sensor, the way v0 watches files (comparison point for M1).

inotify reports created/modified/moved/deleted files, but never which process
did it, and by its own manual page it does not report changes made through
mmap, msync or munmap, and its queue can overflow.
"""

from __future__ import annotations

import os
import time
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers.inotify import InotifyObserver

from ransomguard.sensor.events import Event


class _H(FileSystemEventHandler):
    def __init__(self, cb):
        self.cb = cb

    def on_any_event(self, event):
        if event.is_directory:
            return
        t = time.monotonic_ns()
        m = {"created": "create", "modified": "write", "moved": "rename", "deleted": "unlink", "closed": "close_w"}
        typ = m.get(event.event_type)
        if typ is None:
            return
        dest = getattr(event, "dest_path", None) or None
        self.cb(Event(typ, t, path=os.fsdecode(event.src_path), path2=os.fsdecode(dest) if dest else None,
                      src="inotify", quality="inotify"))


class InotifySensor:
    def __init__(self, on_event: Callable[[Event], None], roots: list[str]):
        self.obs = InotifyObserver()
        for r in roots:
            self.obs.schedule(_H(on_event), r, recursive=True)

    def start(self) -> None:
        self.obs.start()
        time.sleep(0.3)

    def stop(self) -> None:
        self.obs.stop()
        self.obs.join(3)
