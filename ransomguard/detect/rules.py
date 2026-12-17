"""Rule-based detector, per process family (milestone M4).

Plain words
-----------
The detector reads the sensor's events and keeps a small scorecard for every
process family. It does not look for "a lot of writes" (backups and installs
write a lot). It looks for damage to files that already existed before the
family started (the "originals"):

* damaged original   an original now has broken format (a PDF that no longer
                     starts with %PDF), turned into an encoded blob (base64),
                     or jumped to random-looking content (entropy) although
                     its type is normally low-entropy
* replaced original  an original was deleted after the family wrote new,
                     random-looking files in the same folder (copy-then-delete),
                     or renamed to a new extension
* spread             how many folders and file types the family touched
* canary             a decoy file was touched: instant alarm (R1)
* lost events        the sensor had to drop events: a flood is suspicious (T5)

Two time windows are kept, a short one (fast attacks) and a long one (slow
attacks, E3), plus totals since the family started. The thresholds below are
starting values only. They must be tuned on the training profiles (P1 to P3)
and the benign suite, then frozen in the pre-registration, never on test data.

Every state change becomes a *decision record* with all scores and
thresholds, which the agent writes into the chain.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ransomguard.detect.magic import looks_encoded  # noqa: F401 (re-exported)
from ransomguard.sensor.events import Event, exe_identity

LOW_ENTROPY_TYPES = {"text", "pdf", "sqlite", "unknown"}
# Containers that compression and backup tools write. A replacement in one of
# these formats weighs less. Weak point, stated in the paper: an attacker can
# fake the first bytes (the deep re-check and canaries still apply).
KNOWN_CONTAINERS = {"gzip", "zip", "bzip2", "xz", "7z", "zstd", "pgp-armor", "pgp"}
STATES = ["NORMAL", "SUSPICIOUS", "CONFIRMED"]


@dataclass
class Thresholds:
    short_window_s: float = 10.0
    long_window_s: float = 600.0
    suspicious_short: float = 3.0
    confirmed_short: float = 8.0
    suspicious_long: float = 6.0
    confirmed_long: float = 15.0
    probation_confirm: float = 4.0  # after a thaw, a lower bar
    w_damaged: float = 1.0
    w_replaced: float = 1.0
    w_replaced_known: float = 0.25  # replaced by a file in a known container format (gzip, zip, ...)
    pending_unlink_s: float = 5.0  # how long an unlinked original waits for its replacement to be checked
    w_rename_ext: float = 0.5
    w_spread: float = 0.25  # per folder beyond the first two
    w_lost: float = 2.0
    high_entropy: float = 0.97


@dataclass
class Mark:
    t: float
    kind: str
    path: str


@dataclass
class FamilyState:
    family: int
    first_t: float
    marks: deque = field(default_factory=deque)
    damaged: set = field(default_factory=set)
    replaced: set = field(default_factory=set)
    renamed_ext: set = field(default_factory=set)
    new_high: dict = field(default_factory=dict)  # dir -> count of new high-entropy files
    new_known: dict = field(default_factory=dict)  # dir -> count of those in a known container format
    pending_unlinked: dict = field(default_factory=dict)  # dir -> [(original, t)] deleted before a replacement was checked
    dirs: set = field(default_factory=set)
    exts: set = field(default_factory=set)
    files_touched: set = field(default_factory=set)
    first_touch: dict = field(default_factory=dict)  # path -> first time the family touched it (for restore, S1)
    handled: bool = False  # the responder has taken this family
    first_damage_t: float | None = None
    state: str = "NORMAL"
    probation: bool = False
    canary: bool = False
    exe: dict = field(default_factory=dict)


class RuleDetector:
    name = "rules-v1"

    def __init__(self, baseline: dict | None = None, canaries: set[str] | None = None,
                 thresholds: Thresholds | None = None, data_root: str | None = None, clock=time.monotonic_ns):
        """``baseline``: {"root": ..., "files": {rel: {"type", "sha256", ...}}}"""
        self.th = thresholds or Thresholds()
        self.root = data_root or (baseline or {}).get("root", "")
        self.base_types: dict[str, str] = {}
        if baseline:
            root = baseline.get("root", self.root)
            for rel, info in baseline.get("files", {}).items():
                self.base_types[os.path.normpath(os.path.join(root, rel))] = info.get("type", "unknown")
        self.canaries = {os.path.normpath(c) for c in (canaries or set())}
        self.origin: dict[str, str] = {}  # current path -> original path (rename chains, E6)
        self.fam: dict[int, FamilyState] = {}
        self.lost_recent: deque = deque()
        self._lock = threading.Lock()
        self.clock = clock
        self.live_identity = True

    # ------------------------------------------------------------- helpers
    def _state(self, ev: Event) -> FamilyState:
        f = self.fam.get(ev.family)
        if f is None:
            f = self.fam[ev.family] = FamilyState(ev.family, ev.t)
        return f

    def original_of(self, path: str) -> str | None:
        o = self.origin.get(path, path)
        return o if o in self.base_types or o in self.canaries else None

    def _mark(self, f: FamilyState, ev: Event, kind: str, path: str) -> None:
        f.marks.append(Mark(ev.t, kind, path))
        if f.first_damage_t is None and kind in ("damaged", "replaced", "replaced_known", "canary"):
            f.first_damage_t = ev.t

    # ---------------------------------------------------------------- input
    def on_event(self, ev: Event) -> dict | None:
        """Update the family's scorecard. Returns a decision record if its state changed."""
        with self._lock:
            if ev.type == "lost":
                self.lost_recent.append((ev.t, ev.count or 1))
                return None
            if ev.family is None or not ev.path:
                if ev.type == "exec" and ev.family is not None:
                    self._state(ev).exe = {k: v for k, v in ev.extra.items() if k.startswith("exe")}
                return None
            f = self._state(ev)
            path = ev.path
            if ev.type == "exec":
                f.exe = {k: v for k, v in ev.extra.items() if k.startswith("exe")}
                return None
            if ev.type in ("rename_self", "exit", "fork", "signal", "clock_change", "sensor_heartbeat"):
                return None
            f.files_touched.add(path)
            f.first_touch.setdefault(path, ev.t)
            if ev.type == "rename" and ev.path2:
                f.first_touch.setdefault(ev.path2, ev.t)
            d = os.path.dirname(path)
            f.dirs.add(d)
            f.exts.add(Path(path).suffix.lower())
            orig = self.original_of(path)
            if ev.type == "rename" and ev.path2:
                o = self.origin.pop(path, path)
                self.origin[ev.path2] = o
                if Path(ev.path2).suffix.lower() != Path(path).suffix.lower() and (o in self.base_types):
                    f.renamed_ext.add(o)
                    self._mark(f, ev, "rename_ext", o)
                orig = o if o in self.base_types or o in self.canaries else None
                path = ev.path2
            if orig is not None and orig in self.canaries and ev.type != "content":
                f.canary = True
                self._mark(f, ev, "canary", orig)
            elif ev.type == "content":
                self._content(f, ev, path, orig)
            elif ev.type == "unlink" and orig is not None:
                if orig in self.canaries:
                    f.canary = True
                    self._mark(f, ev, "canary", orig)
                elif orig not in f.replaced:
                    if f.new_high.get(d, 0) > 0:
                        self._replaced(f, ev, orig, known=f.new_known.get(d, 0) >= f.new_high[d])
                    else:  # the new copy's content check may still be on its way
                        f.pending_unlinked.setdefault(d, []).append((orig, ev.t))
            return self._evaluate(f, ev.t)

    def _replaced(self, f: FamilyState, ev: Event, orig: str, known: bool) -> None:
        f.replaced.add(orig)
        self._mark(f, ev, "replaced_known" if known else "replaced", orig)

    def _content(self, f: FamilyState, ev: Event, path: str, orig: str | None) -> None:
        x = ev.extra
        if "error" in x:
            return
        ents = x.get("ent") or []
        high = bool(ents) and max(ents) >= self.th.high_entropy
        now_type = x.get("type", "unknown")
        if orig is None:
            if high:  # a new file with random-looking content
                d = os.path.dirname(path)
                known = now_type in KNOWN_CONTAINERS
                f.new_high[d] = f.new_high.get(d, 0) + 1
                f.new_known[d] = f.new_known.get(d, 0) + int(known)
                pend = f.pending_unlinked.get(d)
                while pend:
                    o, t_unl = pend.pop(0)
                    if ev.t - t_unl <= self.th.pending_unlink_s * 1e9 and o not in f.replaced:
                        self._replaced(f, ev, o, known)
                        break
            return
        if orig in self.canaries:
            f.canary = True
            self._mark(f, ev, "canary", orig)
            return
        base_t = self.base_types.get(orig, "unknown")
        broken = base_t != "unknown" and now_type != base_t
        encoded = base_t == "text" and bool(x.get("encoded"))
        jump = high and base_t in LOW_ENTROPY_TYPES
        if (broken or encoded or jump) and orig not in f.damaged:
            f.damaged.add(orig)
            self._mark(f, ev, "damaged", orig)

    # ------------------------------------------------------------- scoring
    def scores(self, f: FamilyState, now: int) -> dict:
        th = self.th
        while f.marks and now - f.marks[0].t > th.long_window_s * 1e9:
            f.marks.popleft()
        short = [m for m in f.marks if now - m.t <= th.short_window_s * 1e9]

        def score(ms):
            dmg = len({m.path for m in ms if m.kind == "damaged"})
            rep = len({m.path for m in ms if m.kind == "replaced"})
            rk = len({m.path for m in ms if m.kind == "replaced_known"})
            ren = len({m.path for m in ms if m.kind == "rename_ext"})
            return th.w_damaged * dmg + th.w_replaced * rep + th.w_replaced_known * rk + th.w_rename_ext * ren, dmg, rep + rk, ren

        s_short, d1, r1, n1 = score(short)
        s_long, d2, r2, n2 = score(list(f.marks))
        spread = th.w_spread * max(0, len(f.dirs) - 2) if (d2 + r2) else 0.0
        lost = sum(n for t, n in self.lost_recent if now - t <= th.short_window_s * 1e9)
        lost_bonus = th.w_lost if lost and (d1 + r1) else 0.0
        return {
            "short": round(s_short + lost_bonus, 3),
            "long": round(s_long + spread, 3),
            "damaged_short": d1, "replaced_short": r1, "rename_ext_short": n1,
            "damaged_long": d2, "replaced_long": r2, "rename_ext_long": n2,
            "damaged_total": len(f.damaged), "replaced_total": len(f.replaced),
            "dirs": len(f.dirs), "exts": len(f.exts), "files_touched": len(f.files_touched),
            "lost_events_short": lost, "canary": f.canary,
        }

    def _evaluate(self, f: FamilyState, now: int) -> dict | None:
        th = self.th
        sc = self.scores(f, now)
        if f.canary:
            new = "CONFIRMED"
        elif sc["short"] >= th.confirmed_short or sc["long"] >= th.confirmed_long:
            new = "CONFIRMED"
        elif f.probation and sc["long"] >= th.probation_confirm:
            new = "CONFIRMED"
        elif sc["short"] >= th.suspicious_short or sc["long"] >= th.suspicious_long:
            new = "SUSPICIOUS"
        else:
            new = "NORMAL"
        if STATES.index(new) <= STATES.index(f.state):
            return None
        old, f.state = f.state, new
        return self.decision(f, old, sc, now)

    def decision(self, f: FamilyState, old: str, sc: dict, now: int) -> dict:
        if not f.exe and self.live_identity:
            f.exe = exe_identity(f.family)  # forked without exec (e.g. a file-server child): ask /proc now
        return {
            "detector": self.name,
            "family": f.family,
            "from": old,
            "state": f.state,
            "t": now,
            "first_damage_t": f.first_damage_t,
            "scores": sc,
            "thresholds": asdict(self.th),
            "exe": f.exe,
            "reason": "canary file touched" if sc["canary"] else "damage to existing files",
        }

    # ------------------------------------------------------ responder access
    def touched(self, family: int) -> dict[str, int]:
        with self._lock:
            f = self.fam.get(family)
            return dict(f.first_touch) if f else {}

    def state_of(self, family: int) -> str:
        with self._lock:
            f = self.fam.get(family)
            return f.state if f else "NORMAL"

    def active_families(self) -> list[int]:
        with self._lock:
            return list(self.fam)

    def scorecard(self, family: int, now: int | None = None) -> dict:
        with self._lock:
            return self.scores(self.fam[family], now or self.clock())

    def confirm_damage(self, family: int, original: str, t: int, how: str) -> dict | None:
        """The responder's deep re-check found damage the sampled probes missed."""
        with self._lock:
            f = self.fam.get(family)
            if f is None or original in f.damaged:
                return None
            f.damaged.add(original)
            f.marks.append(Mark(t, "damaged", original))
            if f.first_damage_t is None:
                f.first_damage_t = t
            return self._evaluate(f, t)

    # ------------------------------------------------------- graduated mode
    def rescore(self, family: int, now: int | None = None) -> dict:
        with self._lock:
            f = self.fam[family]
            return self.scores(f, now or self.clock())

    def thaw(self, family: int) -> None:
        """After a freeze turned out benign: the family runs again, on probation (R4).

        It stays marked SUSPICIOUS, so the next decision it can trigger is
        CONFIRMED, and with a lower bar (``probation_confirm``)."""
        with self._lock:
            f = self.fam[family]
            f.state = "SUSPICIOUS"
            f.probation = True

    def force(self, family: int, state: str, now: int | None = None) -> dict:
        with self._lock:
            f = self.fam[family]
            old, f.state = f.state, state
            return self.decision(f, old, self.scores(f, now or self.clock()), now or self.clock())


class EntropyOnlyDetector:
    """Comparison baseline: count random-looking writes, nothing else.

    No families, no originals, no formats. Alert when at least ``n`` content
    checks in ``window_s`` look random. This is what "just use entropy" gives.
    """

    name = "entropy-only"

    def __init__(self, n: int = 10, window_s: float = 10.0, high: float = 0.97):
        self.n, self.window_s, self.high = n, window_s, high
        self.hits: deque = deque()
        self.fired = False

    def on_event(self, ev: Event) -> dict | None:
        if ev.type != "content" or "error" in ev.extra:
            return None
        ents = ev.extra.get("ent") or []
        if not ents or max(ents) < self.high:
            return None
        self.hits.append(ev.t)
        while self.hits and ev.t - self.hits[0] > self.window_s * 1e9:
            self.hits.popleft()
        if len(self.hits) >= self.n and not self.fired:
            self.fired = True
            return {"detector": self.name, "state": "CONFIRMED", "t": ev.t, "family": ev.family,
                    "scores": {"high_entropy_writes": len(self.hits)}, "thresholds": {"n": self.n, "window_s": self.window_s}}
        return None
