"""The agent with a different responder: collect evidence late, for comparison.

Plain words
-----------
RansomGuard's order is freeze, collect, seal, kill. The paper has to show what
that order buys. This module runs the same sensor, the same detector and the
same collector, but acts the way other tools do:

* ``live``  on the first alarm, collect while the suspect keeps running, and
            collect again at fixed delays. Nothing is frozen or killed.
* ``kill``  on the first alarm, kill the family first, then collect from the
            same process ids.

"First alarm" is SUSPICIOUS or CONFIRMED, the same moment at which RansomGuard
freezes, so the three arms differ only in what they do next.

The arm is chosen with the environment variable ``RG_ARM``. The samples stay
on the VM side (``study-samples/``); the harness scores them against the
emulator's ground truth. Lab use only, never part of the product.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time

from ransomguard.respond import agent as agent_mod
from ransomguard.respond import collect
from ransomguard.respond.freezer import descendants
from ransomguard.respond.responder import Responder

DELAYS = [0.0, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 8.0, 12.0]


class LateResponder(Responder):
    arm = os.environ.get("RG_ARM", "live")
    _started = False

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.done = threading.Event()  # the base class's idle flag belongs to its own queue loop
        self.done.set()

    def submit(self, decision: dict) -> None:
        if decision.get("state") not in ("SUSPICIOUS", "CONFIRMED") or self._started:
            return
        self._started = True
        self.done.clear()
        threading.Thread(target=self._run, args=(decision,), daemon=True, name="rg-late").start()

    def wait_idle(self, timeout: float = 60.0) -> bool:
        return self.done.wait(timeout)

    def stop(self, wait: float = 60.0) -> None:
        self.wait_idle(wait)
        self._stop.set()

    def _members(self, fam: int) -> set[int]:
        return descendants(set(self.families.members(fam)) | {fam})

    def _sample(self, n: int, fam: int, pids: set[int], known: set[int], t_alert: int, delay: float) -> dict:
        d = self.workdir / "study-samples" / f"{n:02d}"
        d.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic_ns()
        for pid in sorted(pids | known):
            facts = collect.process_facts(pid)
            (d / f"{pid}.json").write_text(json.dumps(facts))
            data, _index = collect.memory_dump(pid, self.cfg.memory_cap_bytes)
            if data:
                (d / f"{pid}.mem").write_bytes(data)
        t1 = time.monotonic_ns()
        # hash every file touched so far, as they are on disk right now
        touched = self.det.touched(fam)
        for p in touched:
            try:
                with open(p, "rb") as f:
                    collect.hashlib.sha256(f.read()).hexdigest()
            except OSError:
                pass
        rec = {"n": n, "delay": delay, "t_alert": t_alert, "t_start": t0, "t_proc_done": t1,
               "t_end": time.monotonic_ns(), "alive": sorted(pids), "touched": len(touched)}
        (d / "sample.json").write_text(json.dumps(rec))
        return rec

    def _run(self, dec: dict) -> None:
        fam, t_alert = dec["family"], dec["t"]
        t_go = time.monotonic_ns()
        try:
            known = self._members(fam)
            if self.arm == "kill":
                for p in sorted(known):
                    try:
                        os.kill(p, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and any(_running(p) for p in known):
                    time.sleep(0.005)
                self._sample(0, fam, set(), known, t_alert, 0.0)
            else:
                for n, delay in enumerate(DELAYS):
                    left = (t_go + delay * 1e9 - time.monotonic_ns()) / 1e9
                    if left > 0:
                        time.sleep(left)
                    self._sample(n, fam, self._members(fam), known, t_alert, delay)
        except Exception as exc:  # noqa: BLE001 - keep the failure visible to the harness
            self.chain.append("responder_error", {"error": f"{type(exc).__name__}: {exc}"[:400]})
        finally:
            self.done.set()


def _running(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except (OSError, IndexError):
        return False


if __name__ == "__main__":
    agent_mod.Responder = LateResponder
    sys.exit(agent_mod.main())
