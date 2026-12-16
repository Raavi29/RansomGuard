"""The sealed evidence package (milestone M5). Layout version 1.

Plain words
-----------
The package is the forensic product the paper is about. It is a folder::

    manifest.json   every item: SHA-256, size, where it came from, when
    chain.jsonl     the event chain from run start up to the seal
    decision.json   detector scores, thresholds, model hash
    process/<pid>/  cmdline, environ, maps, status, open files, exe hash,
                    optional memory dump
    files/hashes.json  hash of every file the family touched (read from the
                    read-only incident snapshot)
    snapshot.json   name and details of the incident snapshot
    custody.jsonl   what the collector did, in order
    seal.json       the seal: a chain entry naming the manifest hash and the
                    chain head
  added by the host:
    receipt.json    Ed25519 signature over the seal, plus host receive time
    supplement/     copies of a capped sample of files, made after the seal,
                    each matching a sealed hash (loophole R3)

The seal is itself the next chain entry, stamped with the run key. So the
package, the chain and the host's copy all lock together.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from ransomguard import PACKAGE_LAYOUT_VERSION
from ransomguard.chain.chain import ChainWriter, entry_hash
from ransomguard.common.clock import mono_ns
from ransomguard.common.encoding import canonical


class PackageBuilder:
    def __init__(self, workdir: str | os.PathLike, run_id: str, pkg_id: str):
        self.dir = Path(workdir) / pkg_id
        self.dir.mkdir(parents=True, exist_ok=False)
        self.run_id = run_id
        self.pkg_id = pkg_id
        self.items: dict[str, dict] = {}
        self.custody: list[dict] = []

    def _record(self, rel: str, data: bytes, source: str, kind: str) -> None:
        self.items[rel] = {
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "source": source,
            "kind": kind,
            "t": mono_ns(),
        }

    def add_bytes(self, rel: str, data: bytes, source: str, kind: str) -> None:
        out = self.dir / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "xb") as f:
            f.write(data)
        self._record(rel, data, source, kind)
        self.custody.append({"t": mono_ns(), "actor": "collector", "action": "collected", "path": rel, "kind": kind})

    def add_json(self, rel: str, obj, source: str, kind: str) -> None:
        self.add_bytes(rel, json.dumps(obj, indent=2, sort_keys=True).encode(), source, kind)

    def note_skipped(self, what: str, why: str) -> None:
        self.custody.append({"t": mono_ns(), "actor": "collector", "action": "skipped", "what": what, "why": why})

    def seal(self, chain: ChainWriter, snapshot_ref: dict | None = None, extra: dict | None = None) -> dict:
        """Write chain.jsonl + custody + manifest, then append the seal entry atomically."""

        def make_body(entries: list[dict]) -> dict:
            data = b"".join(canonical(e) + b"\n" for e in entries)
            self.add_bytes("chain.jsonl", data, "chain-writer", "chain")
            self.add_bytes(
                "custody.jsonl", b"".join(canonical(c) + b"\n" for c in self.custody), "collector", "custody"
            )
            manifest = {
                "layout_version": PACKAGE_LAYOUT_VERSION,
                "run": self.run_id,
                "pkg": self.pkg_id,
                "items": sorted(self.items.values(), key=lambda x: x["path"]),
            }
            mbytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
            with open(self.dir / "manifest.json", "xb") as f:
                f.write(mbytes)
            head = {"seq": entries[-1]["seq"], "hash": entry_hash(entries[-1])} if entries else None
            return {
                "pkg": self.pkg_id,
                "manifest_sha256": hashlib.sha256(mbytes).hexdigest(),
                "chain_head": head,
                "snapshot": snapshot_ref or {},
                "layout_version": PACKAGE_LAYOUT_VERSION,
                **(extra or {}),
            }

        seal_entry = chain.seal_with(make_body)
        with open(self.dir / "seal.json", "xb") as f:
            f.write(json.dumps(seal_entry, indent=2, sort_keys=True).encode())
        return seal_entry

    def upload_files(self) -> dict[str, str]:
        out = {}
        for p in self.dir.rglob("*"):
            if p.is_file():
                rel = str(p.relative_to(self.dir))
                out[rel] = base64.b64encode(p.read_bytes()).decode()
        return out
