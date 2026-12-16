"""Undo the emulator using the key escrowed on the host (milestone M2).

Decrypting must give back files whose SHA-256 equals the baseline. That proves
the emulator only did what its ground truth says, and gives a second way to
recover the lab besides RansomGuard's own restore.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ransomguard.common.encoding import dec_path

BLOCK = 4096


def _ctr(key: bytes, nonce16: bytes, data: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.CTR(nonce16)).decryptor()
    return d.update(data) + d.finalize()


def undo(data: bytes, key: bytes, rec: dict) -> bytes:
    alg = rec["alg"]
    nonce = bytes.fromhex(rec["nonce"])
    if alg == "AES-GCM":
        return AESGCM(key).decrypt(nonce, data, None)
    if alg == "AES-GCM+base64":
        return AESGCM(key).decrypt(nonce, base64.b64decode(data), None)
    if alg == "AES-CTR":
        return _ctr(key, nonce, data)
    if alg == "AES-CTR-skip512":
        return data[:512] + _ctr(key, nonce, data[512:])
    if alg == "AES-CTR-blocks":
        out = bytearray(data)
        for i in rec["blocks"]:
            chunk = data[i : i + BLOCK]
            out[i : i + len(chunk)] = _ctr(key, ((int.from_bytes(nonce, "big") + i) % (1 << 128)).to_bytes(16, "big"), chunk)
        return bytes(out)
    raise ValueError(f"unknown alg {alg}")


def decrypt_from_groundtruth(records: list[dict]) -> list[dict]:
    keys = {}
    results = []
    for r in records:
        if r.get("kind") == "key":
            keys[r["run"]] = base64.b64decode(r["key_b64"])
    for r in records:
        if r.get("kind") != "done":
            continue
        key = keys[r["run"]]
        src = Path(dec_path(r["new_path"]["raw"]))
        dst = Path(dec_path(r["path"]["raw"]))
        try:
            plain = undo(src.read_bytes(), key, r)
            with open(dst, "wb") as f:
                f.write(plain)
            if src != dst:
                os.unlink(src)
            results.append({"path": str(dst), "ok": True})
        except Exception as exc:  # noqa: BLE001
            results.append({"path": str(dst), "ok": False, "error": str(exc)})
    return results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Undo the RansomGuard emulator from its escrowed key")
    ap.add_argument("--groundtruth", required=True, help="groundtruth.jsonl from the host store")
    args = ap.parse_args(argv)
    recs = [json.loads(x) for x in Path(args.groundtruth).read_text().splitlines() if x.strip()]
    res = decrypt_from_groundtruth(recs)
    bad = [r for r in res if not r["ok"]]
    print(json.dumps({"decrypted": len(res) - len(bad), "failed": bad}, indent=2))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
