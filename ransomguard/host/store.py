"""Host evidence store and online checks (milestone M3, loopholes T1, T3, K3, K4).

Plain words
-----------
The host is the trusted side. It keeps:

* the chain entries it received, in arrival order, append-only, each checked
  on arrival (right run, right next number, right "prev" link, right stamp);
* the newest head (number + hash) with the host's own receive time, so a
  package that ends earlier than what the host already saw is caught (T3);
* sealed packages, write-once, each with a receipt signed by the host key;
* a custody log: every action on evidence, who did it, when, hashes before
  and after (K4);
* alarms, for example a VM that went silent (T2, T6).

Layout::

    <root>/keys/...                 host keys (see keys.py)
    <root>/runs/<run>/chain.jsonl    entries as received
    <root>/runs/<run>/heads.jsonl    {seq, hash, host_time}
    <root>/runs/<run>/rejected.jsonl entries that failed the online check
    <root>/runs/<run>/alarms.jsonl
    <root>/runs/<run>/groundtruth.jsonl
    <root>/runs/<run>/packages/<pkg>/...   + receipt.json
    <root>/runs/<run>/custody.jsonl
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable

from ransomguard.chain.chain import entry_hash, genesis_hash, mac_entry, next_key
from ransomguard.common.encoding import canonical
from ransomguard.host.keys import HostKeys

SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


def seq_of(e: dict) -> int:
    return int(e["seq"])


def host_time() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_relpath(rel: str) -> str:
    """Reject absolute paths, '..', NUL and other tricks (loophole T7, C1)."""
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        raise ValueError(f"unsafe path {rel!r}")
    p = PurePosixPath(rel)
    if p.is_absolute() or any(part in ("..", "", ".") for part in p.parts):
        raise ValueError(f"unsafe path {rel!r}")
    return str(p)


@dataclass
class RunState:
    run_id: str
    nonce: str
    key: bytes
    next_seq: int = 0
    prev: str = ""
    last_rx_mono: float = field(default_factory=time.monotonic)
    active: bool = True
    silent_alarm_raised: bool = False
    hashes: dict = field(default_factory=dict)  # seq -> entry hash, for fast lookups
    lock: threading.Lock = field(default_factory=threading.Lock)


class HostStore:
    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.keys = HostKeys(self.root / "keys")
        self._runs: dict[str, RunState] = {}
        self._lock = threading.Lock()
        self._watch_thread: threading.Thread | None = None
        self._watch_stop = threading.Event()
        self.on_alarm: Callable[[str, dict], None] | None = None
        self.on_package: list[Callable[[str, str, dict], None]] = []

    # ------------------------------------------------------------------ runs
    def run_dir(self, run_id: str) -> Path:
        if not SAFE_ID.match(run_id):
            raise ValueError("bad run id")
        return self.root / "runs" / run_id

    def new_run(self, meta: dict | None = None):
        creds = self.keys.new_run()
        d = self.run_dir(creds.run_id)
        d.mkdir(parents=True, exist_ok=False)
        (d / "meta.json").write_text(
            json.dumps(
                {
                    "run": creds.run_id,
                    "key_fingerprint": creds.fingerprint,
                    "host_pubkey": self.keys.public_b64,
                    "created": host_time(),
                    **(meta or {}),
                },
                indent=2,
            )
        )
        with self._lock:
            self._runs[creds.run_id] = RunState(
                creds.run_id, creds.nonce, creds.key0, prev=genesis_hash(creds.run_id, creds.nonce)
            )
        self.custody(creds.run_id, "host", "run_started", {"key_fingerprint": creds.fingerprint})
        return creds

    def _state(self, run_id: str) -> RunState:
        with self._lock:
            st = self._runs.get(run_id)
        if st is None:
            # host restarted: rebuild state from what it already stored
            st = self._rebuild_state(run_id)
        return st

    def _rebuild_state(self, run_id: str) -> RunState:
        key0 = self.keys.run_key(run_id)
        nonce = self.keys.run_nonce(run_id)
        st = RunState(run_id, nonce, key0, prev=genesis_hash(run_id, nonce))
        path = self.run_dir(run_id) / "chain.jsonl"
        if path.exists():
            for line in path.read_bytes().splitlines():
                e = json.loads(line)
                st.key = next_key(st.key)
                st.prev = entry_hash(e)
                st.hashes[e["seq"]] = st.prev
                st.next_seq = e["seq"] + 1
        with self._lock:
            self._runs[run_id] = st
        return st

    def end_run(self, run_id: str) -> None:
        st = self._state(run_id)
        st.active = False
        self.custody(run_id, "host", "run_ended", {"head_seq": st.next_seq - 1, "head": st.prev})

    # ----------------------------------------------------------------- chain
    def receive_chain(self, run_id: str, entries: list[dict]) -> dict:
        """Check each entry on arrival and store the good ones append-only."""
        st = self._state(run_id)
        d = self.run_dir(run_id)
        accepted = 0
        with st.lock:
            st.last_rx_mono = time.monotonic()
            st.silent_alarm_raised = False
            for e in entries:
                problem = self._check_entry(st, e)
                if problem == "duplicate":
                    continue
                if problem:
                    self._append(d / "rejected.jsonl", {"host_time": host_time(), "problem": problem, "entry": e})
                    self.alarm(run_id, "entry_rejected", {"seq": e.get("seq"), "problem": problem})
                    return {"ok": False, "problem": problem, "expected_seq": st.next_seq}
                self._append_raw(d / "chain.jsonl", canonical(e))
                st.key = next_key(st.key)
                st.prev = entry_hash(e)
                st.hashes[seq_of(e)] = st.prev
                st.next_seq += 1
                accepted += 1
            self._append(
                d / "heads.jsonl",
                {"seq": st.next_seq - 1, "hash": st.prev, "host_time": host_time(), "n": accepted},
            )
        return {"ok": True, "head_seq": st.next_seq - 1, "accepted": accepted}

    def _check_entry(self, st: RunState, e: dict) -> str | None:
        try:
            seq = int(e["seq"])
        except (KeyError, TypeError, ValueError):
            return "no seq"
        if seq < st.next_seq:
            if st.hashes.get(seq) == entry_hash(e):
                return "duplicate"
            return f"rewrite of already-received entry {seq}"
        if seq > st.next_seq:
            return f"gap: expected {st.next_seq}, got {seq}"
        if e.get("run") != st.run_id or e.get("nonce") != st.nonce:
            return "wrong run or nonce (replay or swap)"
        if e.get("prev") != st.prev:
            return "prev link does not match"
        body = {k: v for k, v in e.items() if k != "mac"}
        if mac_entry(st.key, body) != e.get("mac"):
            return "bad mac"
        return None

    def stored_chain(self, run_id: str) -> list[dict]:
        path = self.run_dir(run_id) / "chain.jsonl"
        if not path.exists():
            return []
        return [json.loads(x) for x in path.read_bytes().splitlines() if x.strip()]

    def stored_entry(self, run_id: str, seq: int) -> dict | None:
        for e in self.stored_chain(run_id):
            if e["seq"] == seq:
                return e
        return None

    def head(self, run_id: str) -> dict:
        st = self._state(run_id)
        return {"seq": st.next_seq - 1, "hash": st.prev}

    # -------------------------------------------------------------- packages
    def receive_package(self, run_id: str, pkg_id: str, files: dict[str, str], wait_for_seal: float = 3.0) -> dict:
        """Check a sealed package and store it write-once; return a signed receipt."""
        if not SAFE_ID.match(pkg_id):
            return {"ok": False, "problem": "bad package id"}
        try:
            blobs = {safe_relpath(k): base64.b64decode(v) for k, v in files.items()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "problem": f"bad file entry: {exc}"}
        if "seal.json" not in blobs or "manifest.json" not in blobs:
            return {"ok": False, "problem": "seal.json or manifest.json missing"}
        seal = json.loads(blobs["seal.json"])
        manifest_bytes = blobs["manifest.json"]
        if seal.get("kind") != "seal" or seal.get("run") != run_id:
            return {"ok": False, "problem": "seal is not a seal entry of this run"}
        # the seal entry must already be in the host's copy of the chain
        st = self._state(run_id)
        deadline = time.monotonic() + wait_for_seal
        while st.hashes.get(seal.get("seq")) is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if st.hashes.get(seal.get("seq")) != entry_hash(seal):
            return {"ok": False, "problem": "seal entry not in host chain (or different)"}
        if hashlib.sha256(manifest_bytes).hexdigest() != seal["body"].get("manifest_sha256"):
            return {"ok": False, "problem": "manifest hash does not match seal"}
        manifest = json.loads(manifest_bytes)
        listed = {safe_relpath(it["path"]): it for it in manifest.get("items", [])}
        for rel, item in listed.items():
            if rel not in blobs:
                return {"ok": False, "problem": f"listed item missing: {rel}"}
            if hashlib.sha256(blobs[rel]).hexdigest() != item["sha256"]:
                return {"ok": False, "problem": f"hash mismatch: {rel}"}
        extra = set(blobs) - set(listed) - {"seal.json", "manifest.json"}
        if extra:
            return {"ok": False, "problem": f"unlisted files: {sorted(extra)[:5]}"}
        pdir = self.run_dir(run_id) / "packages" / pkg_id
        try:
            pdir.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            return {"ok": False, "problem": "package already stored (write-once)"}
        for rel, data in blobs.items():
            out = pdir / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, "xb") as f:
                f.write(data)
            os.chmod(out, 0o444)
        receipt = {
            "v": 1,
            "run": run_id,
            "pkg": pkg_id,
            "seal_seq": seal["seq"],
            "seal_hash": entry_hash(seal),
            "manifest_sha256": seal["body"]["manifest_sha256"],
            "host_head": self.head(run_id),
            "host_time": host_time(),
            "host_key_fpr": self.keys.fingerprint,
        }
        receipt["sig"] = self.keys.sign(canonical({k: v for k, v in receipt.items() if k != "sig"}))
        with open(pdir / "receipt.json", "x") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
        self.custody(
            run_id, "host-sink", "package_received", {"pkg": pkg_id, "manifest_sha256": receipt["manifest_sha256"]}
        )
        for cb in list(self.on_package):  # e.g. the network witness seals its side now
            threading.Thread(target=cb, args=(run_id, pkg_id, seal), daemon=True).start()
        return {"ok": True, "receipt": receipt}

    def receive_supplement(self, run_id: str, pkg_id: str, files: dict[str, str]) -> dict:
        """File copies made after the seal (loophole R3). Each copy must match
        the hash already sealed in files/hashes.json."""
        pdir = self.run_dir(run_id) / "packages" / pkg_id
        sealed_path = pdir / "files" / "hashes.json"
        if not sealed_path.exists():
            return {"ok": False, "problem": "no sealed hashes for this package"}
        sealed = json.loads(sealed_path.read_text())
        by_hash = {v.get("sha256") for v in sealed.get("files", {}).values()}
        stored = 0
        refused = []
        for rel, b64 in files.items():
            rel = safe_relpath(rel)
            data = base64.b64decode(b64)
            h = hashlib.sha256(data).hexdigest()
            if h not in by_hash:
                refused.append(rel)
                continue
            out = pdir / "supplement" / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            if out.exists():
                continue
            with open(out, "xb") as f:
                f.write(data)
            os.chmod(out, 0o444)
            stored += 1
        self.custody(run_id, "host-sink", "supplement_received", {"pkg": pkg_id, "stored": stored, "refused": refused})
        return {"ok": True, "stored": stored, "refused": refused}

    # ------------------------------------------------------- ground truth
    def receive_groundtruth(self, run_id: str, records: list[dict]) -> dict:
        d = self.run_dir(run_id)
        d.mkdir(parents=True, exist_ok=True)
        for r in records:
            self._append(d / "groundtruth.jsonl", {"host_time": host_time(), **r})
        return {"ok": True, "n": len(records)}

    # --------------------------------------------------------------- custody
    def custody(self, run_id: str, actor: str, action: str, details: dict | None = None) -> dict:
        """Append a signed, hash-linked custody record (loophole K4)."""
        d = self.run_dir(run_id)
        d.mkdir(parents=True, exist_ok=True)
        path = d / "custody.jsonl"
        with self._lock:
            prev = "genesis"
            if path.exists():
                lines = path.read_bytes().splitlines()
                if lines:
                    prev = hashlib.sha256(lines[-1]).hexdigest()
            rec = {"time": host_time(), "actor": actor, "action": action, "details": details or {}, "prev": prev}
            rec["sig"] = self.keys.sign(canonical({k: v for k, v in rec.items() if k != "sig"}))
            self._append_raw(path, canonical(rec))
        return rec

    # ---------------------------------------------------------------- alarms
    def alarm(self, run_id: str, kind: str, details: dict) -> None:
        rec = {"host_time": host_time(), "kind": kind, "details": details}
        self._append(self.run_dir(run_id) / "alarms.jsonl", rec)
        if self.on_alarm:
            try:
                self.on_alarm(run_id, rec)
            except Exception:  # noqa: BLE001 - an alarm handler must never kill the sink
                pass

    def start_watchdog(self, silence_limit: float = 3.0, period: float = 0.5) -> None:
        """Alarm when an active run goes quiet (missed heartbeats, T2/T6)."""

        def loop():
            while not self._watch_stop.wait(period):
                with self._lock:
                    states = list(self._runs.values())
                now = time.monotonic()
                for st in states:
                    if st.active and not st.silent_alarm_raised and now - st.last_rx_mono > silence_limit:
                        st.silent_alarm_raised = True
                        self.alarm(
                            st.run_id,
                            "vm_silent",
                            {"silent_for_s": round(now - st.last_rx_mono, 3), "last_seq": st.next_seq - 1},
                        )

        self._watch_thread = threading.Thread(target=loop, name="rg-watchdog", daemon=True)
        self._watch_thread.start()

    def stop_watchdog(self) -> None:
        self._watch_stop.set()

    # ---------------------------------------------------------------- utils
    def _append(self, path: Path, obj: dict) -> None:
        self._append_raw(path, canonical(obj))

    @staticmethod
    def _append_raw(path: Path, line: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, line + b"\n")
        finally:
            os.close(fd)
