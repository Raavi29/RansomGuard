"""The event chain: a hash-chained, forward-secure log (milestone M3).

Plain words
-----------
Every record ("entry") stores the hash of the entry before it. Change one
old entry and every later "prev" link stops matching, so the edit shows.

Each entry is also stamped with a short code (an HMAC) made with a secret key.
Right after stamping, the key is replaced by SHA-256 of itself and the old key
is wiped. This is a key *ratchet*. Someone who steals the key at entry 500
cannot stamp a fake entry 200, because they cannot run SHA-256 backwards.
This idea is called forward-secure logging (loophole K1).

The first key (``key0``) is made on the host for each run and sent over the
private link. It is never written to the VM's disk (loophole K2). The host
keeps a copy, so the host can check every stamp.

Entry layout (version 1)::

    {"v":1, "run":..., "boot":..., "nonce":..., "seq":N, "t":<monotonic ns>,
     "wall":<ISO time, informative only>, "kind":..., "body":{...},
     "prev":<sha256 of previous entry>, "mac":<hmac-sha256>}

``mac`` covers every other field. ``prev`` of entry N is the SHA-256 of the
canonical bytes of entry N-1 *including* its mac.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from pathlib import Path
from typing import Any, Callable, Iterable

from ransomguard.common.clock import boot_id as _boot_id
from ransomguard.common.clock import mono_ns, wall_iso
from ransomguard.common.encoding import canonical

CHAIN_VERSION = 1
RATCHET_LABEL = b"ransomguard-ratchet-v1"


def genesis_hash(run_id: str, nonce: str) -> str:
    """The ``prev`` value of entry 0. Binds the chain to its run and nonce."""
    return hashlib.sha256(b"ransomguard-genesis-v1|" + run_id.encode() + b"|" + nonce.encode()).hexdigest()


def entry_hash(entry: dict) -> str:
    return hashlib.sha256(canonical(entry)).hexdigest()


def next_key(key: bytes) -> bytes:
    """One ratchet step: key_{i+1} = SHA-256(label || key_i)."""
    return hashlib.sha256(RATCHET_LABEL + bytes(key)).digest()


def mac_entry(key: bytes, entry_without_mac: dict) -> str:
    return hmac.new(bytes(key), canonical(entry_without_mac), hashlib.sha256).hexdigest()


class RatchetKey:
    """Holds the current MAC key and moves it forward after every use.

    Python cannot promise that old key bytes are gone from memory (strings and
    bytes are immutable and may be copied). We keep the key in a ``bytearray``
    and overwrite it, which is the best a Python program can do. The paper
    must state this as a limit of the prototype.
    """

    def __init__(self, key0: bytes):
        if len(key0) < 16:
            raise ValueError("run key too short")
        self._key = bytearray(key0)
        self.index = 0

    def stamp(self, entry_without_mac: dict) -> str:
        if self._key is None:
            raise RuntimeError("key wiped")
        code = mac_entry(bytes(self._key), entry_without_mac)
        new = next_key(bytes(self._key))
        for i in range(len(self._key)):
            self._key[i] = 0
        self._key[:] = new
        self.index += 1
        return code

    def peek_for_test(self) -> bytes:
        """Only for the tamper suite: 'steal' the current key."""
        return bytes(self._key)

    def wipe(self) -> None:
        if self._key is not None:
            for i in range(len(self._key)):
                self._key[i] = 0
            self._key = None


class ChainWriter:
    """Appends entries, keeps a local cache file, and hands entries to a shipper.

    The local file is only a cache. The trusted copy is the one the host has
    already received (loophole T1).
    """

    def __init__(
        self,
        run_id: str,
        key0: bytes,
        nonce: str,
        local_path: str | os.PathLike | None = None,
        on_entry: Callable[[dict], None] | None = None,
        boot: str | None = None,
        clock: Callable[[], int] = mono_ns,
    ):
        self.run_id = run_id
        self.nonce = nonce
        self.boot = boot or _boot_id()
        self._key = RatchetKey(key0)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = genesis_hash(run_id, nonce)
        self._clock = clock
        self._on_entry = on_entry
        self.local_path = Path(local_path) if local_path else None
        self._fh = None
        if self.local_path:
            self.local_path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(self.local_path, "ab", buffering=0)
        self.entries: list[dict] = []  # in-memory copy for packaging

    @property
    def head(self) -> dict:
        with self._lock:
            return {"seq": self._seq - 1, "hash": self._prev}

    def append(self, kind: str, body: dict | None = None, t: int | None = None) -> dict:
        with self._lock:
            entry = self._append_locked(kind, body, t)
        if self._on_entry is not None:
            self._on_entry(entry)
        return entry

    def seal_with(self, make_body: Callable[[list[dict]], dict], kind: str = "seal") -> dict:
        """Append a seal entry atomically.

        ``make_body`` receives every entry so far (the seal will be the very
        next one) and returns the seal body, for example after writing the
        package's chain.jsonl and manifest. No other entry can slip in between.
        """
        with self._lock:
            body = make_body(list(self.entries))
            entry = self._append_locked(kind, body, None)
        if self._on_entry is not None:
            self._on_entry(entry)
        return entry

    def _append_locked(self, kind: str, body: dict | None, t: int | None) -> dict:
        entry: dict[str, Any] = {
            "v": CHAIN_VERSION,
            "run": self.run_id,
            "boot": self.boot,
            "nonce": self.nonce,
            "seq": self._seq,
            "t": int(t if t is not None else self._clock()),
            "wall": wall_iso(),
            "kind": kind,
            "body": body or {},
            "prev": self._prev,
        }
        canonical(entry)  # fail early on anything that is not plain JSON
        entry["mac"] = self._key.stamp(entry)
        self._prev = entry_hash(entry)
        self._seq += 1
        self.entries.append(entry)
        if self._fh is not None:
            self._fh.write(canonical(entry) + b"\n")
        return entry

    def entries_upto(self, seq: int) -> list[dict]:
        with self._lock:
            return [e for e in self.entries if e["seq"] <= seq]

    def close(self) -> None:
        self._key.wipe()
        if self._fh is not None:
            self._fh.close()
            self._fh = None


def read_chain(path: str | os.PathLike) -> list[dict]:
    out = []
    with open(path, "rb") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def write_chain(path: str | os.PathLike, entries: Iterable[dict]) -> None:
    with open(path, "wb") as f:
        for e in entries:
            f.write(canonical(e) + b"\n")
