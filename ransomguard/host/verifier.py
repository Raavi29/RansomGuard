"""Independent verifier (milestones M3 and M7, loophole K5).

Plain words
-----------
This is the "second pair of eyes". It checks a sealed package and the run's
chain without trusting the code that made them. On purpose it does NOT import
anything from the VM-side code (``ransomguard.chain``, ``ransomguard.common``,
``ransomguard.respond``). It re-implements the few rules it needs from the
written spec, so a bug in the writer cannot hide itself here. It can also
cross-check file hashes with the system's own ``sha256sum`` tool.

What it checks, and the finding it reports when something is wrong:

1. manifest   every listed item is there and its SHA-256 matches; nothing
              unlisted; no unsafe paths
2. chain      entry 0 starts from the run's genesis value; numbers have no
              gaps; every "prev" link and every stamp (HMAC with the ratchet
              key) is right; run id and nonce never change
3. seal       the seal entry comes right after the packaged chain, is stamped
              correctly and names this manifest's hash
4. receipt    the host's Ed25519 signature is valid and binds this seal
5. host copy  the package's chain equals what the host received while the run
              was going (catches cut-off logs and swapped older copies, T3)
6. order      freeze -> seal -> receipt -> contain -> restore -> verify (S6)
7. custody    custody records are linked and signed by the host
8. supplement each file copied after the seal matches a sealed hash

The answer is PASS only if there are no findings.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# ---------------------------------------------------------------- spec copy
# These four functions restate the chain spec (docs/learn/03-evidence-chain.md).
# They are intentionally written again here instead of imported.


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _h(entry: dict) -> str:
    return hashlib.sha256(_canon(entry)).hexdigest()


def _genesis(run_id: str, nonce: str) -> str:
    return hashlib.sha256(b"ransomguard-genesis-v1|" + run_id.encode() + b"|" + nonce.encode()).hexdigest()


def _ratchet(key: bytes) -> bytes:
    return hashlib.sha256(b"ransomguard-ratchet-v1" + key).digest()


RESPONSE_ORDER = ["freeze", "seal", "receipt", "contain", "restore", "recovery_verified"]
PACKAGE_TOP = {"manifest.json", "seal.json", "receipt.json"}


class Finding(dict):
    pass


def _f(check: str, problem: str, **where) -> Finding:
    return Finding(check=check, problem=problem, **where)


# ------------------------------------------------------------------- chain
def verify_chain(entries: list[dict], key0: bytes, run_id: str, nonce: str, start_seq: int = 0) -> list[Finding]:
    """Check links, numbers and stamps. Names the first broken entry."""
    findings: list[Finding] = []
    key = key0
    prev = _genesis(run_id, nonce)
    expected = start_seq
    for idx, e in enumerate(entries):
        seq = e.get("seq")
        if seq != expected:
            findings.append(_f("chain", f"expected entry {expected}, found {seq} (deleted, reordered or inserted)", seq=seq, index=idx))
            return findings
        if e.get("run") != run_id or e.get("nonce") != nonce:
            findings.append(_f("chain", "entry belongs to another run (replay or swap)", seq=seq))
            return findings
        if e.get("prev") != prev:
            findings.append(_f("chain", "prev link broken (an earlier entry was changed or removed)", seq=seq))
            return findings
        body = {k: v for k, v in e.items() if k != "mac"}
        want = hmac.new(key, _canon(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, str(e.get("mac", ""))):
            findings.append(_f("chain", "stamp (MAC) does not verify: entry edited or forged", seq=seq))
            return findings
        prev = _h(e)
        key = _ratchet(key)
        expected += 1
    return findings


def _chain_key_at(key0: bytes, n: int) -> bytes:
    k = key0
    for _ in range(n):
        k = _ratchet(k)
    return k


# --------------------------------------------------------------- packages
def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _safe(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel or "\n" in rel:
        return False
    p = PurePosixPath(rel)
    return not p.is_absolute() and all(x not in ("..", ".", "") for x in p.parts)


def _sha256sum_tool(paths: list[Path]) -> dict[str, str]:
    if not paths or shutil.which("sha256sum") is None:
        return {}
    out = subprocess.run(["sha256sum", "--", *map(str, paths)], capture_output=True, text=True, check=False)
    res = {}
    for line in out.stdout.splitlines():
        digest, _, name = line.partition("  ")
        res[name] = digest
    return res


def verify_package(
    pkg_dir: str | Path,
    key0: bytes,
    nonce: str,
    host_pubkey_raw: bytes,
    host_chain: list[dict] | None = None,
    custody: list[dict] | None = None,
    use_system_tool: bool = True,
) -> dict:
    pkg = Path(pkg_dir)
    findings: list[Finding] = []
    checked = {"items": 0, "chain_entries": 0}

    # 1 manifest -----------------------------------------------------------
    try:
        manifest_bytes = (pkg / "manifest.json").read_bytes()
        manifest = json.loads(manifest_bytes)
    except Exception as exc:  # noqa: BLE001
        return {"verdict": "FAIL", "findings": [_f("manifest", f"unreadable: {exc}")], "checked": checked}
    run_id = manifest.get("run", "")
    listed = {}
    for it in manifest.get("items", []):
        rel = it.get("path")
        if not _safe(rel):
            findings.append(_f("manifest", "unsafe path in manifest", path=rel))
            continue
        listed[rel] = it
    tool_hashes = _sha256sum_tool([pkg / r for r in listed if (pkg / r).is_file()]) if use_system_tool else {}
    for rel, it in listed.items():
        p = pkg / rel
        if p.is_symlink() or not p.is_file():
            findings.append(_f("manifest", "listed item missing or not a regular file", path=rel))
            continue
        got = _sha256_file(p)
        if got != it.get("sha256"):
            findings.append(_f("manifest", "hash does not match manifest", path=rel))
        tool = tool_hashes.get(str(p))
        if tool and tool != got:
            findings.append(_f("manifest", "sha256sum tool disagrees with Python hash", path=rel))
        checked["items"] += 1
    for p in pkg.rglob("*"):
        if p.is_dir():
            continue
        rel = str(p.relative_to(pkg))
        if rel in PACKAGE_TOP or rel.startswith("supplement/") or rel in listed:
            continue
        findings.append(_f("manifest", "file in package that the manifest does not list", path=rel))

    # 2 chain ----------------------------------------------------------------
    chain = []
    try:
        for line in (pkg / "chain.jsonl").read_bytes().splitlines():
            if line.strip():
                chain.append(json.loads(line))
    except Exception as exc:  # noqa: BLE001
        findings.append(_f("chain", f"chain.jsonl unreadable: {exc}"))
    findings += verify_chain(chain, key0, run_id, nonce)
    checked["chain_entries"] = len(chain)

    # 3 seal -----------------------------------------------------------------
    try:
        seal = json.loads((pkg / "seal.json").read_bytes())
    except Exception as exc:  # noqa: BLE001
        seal = None
        findings.append(_f("seal", f"seal.json unreadable: {exc}"))
    if seal is not None:
        n = len(chain)
        if seal.get("kind") != "seal" or seal.get("seq") != n:
            findings.append(_f("seal", f"seal must be entry {n} right after the packaged chain", seq=seal.get("seq")))
        else:
            sub = verify_chain(chain + [seal], key0, run_id, nonce)
            if sub:
                findings.append(_f("seal", "seal entry does not link or verify", seq=seal.get("seq")))
        if seal.get("body", {}).get("manifest_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
            findings.append(_f("seal", "seal names a different manifest"))

    # 4 receipt --------------------------------------------------------------
    rpath = pkg / "receipt.json"
    if not rpath.exists():
        findings.append(_f("receipt", "no host receipt"))
    else:
        receipt = json.loads(rpath.read_bytes())
        sig = receipt.get("sig", "")
        data = _canon({k: v for k, v in receipt.items() if k != "sig"})
        try:
            Ed25519PublicKey.from_public_bytes(host_pubkey_raw).verify(base64.b64decode(sig), data)
        except Exception:  # noqa: BLE001
            findings.append(_f("receipt", "host signature does not verify"))
        if seal is not None and receipt.get("seal_hash") != _h(seal):
            findings.append(_f("receipt", "receipt is for a different seal"))
        if receipt.get("manifest_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
            findings.append(_f("receipt", "receipt is for a different manifest"))
        if receipt.get("run") != run_id:
            findings.append(_f("receipt", "receipt is for another run"))

    # 5 host copy ------------------------------------------------------------
    if host_chain is not None:
        host_by_seq = {e.get("seq"): e for e in host_chain}
        for e in chain + ([seal] if seal else []):
            he = host_by_seq.get(e.get("seq"))
            if he is None:
                findings.append(_f("host_copy", "host never received this entry", seq=e.get("seq")))
                break
            if _h(he) != _h(e):
                findings.append(_f("host_copy", "package entry differs from the host's copy", seq=e.get("seq")))
                break
        if seal is not None and host_chain:
            # T3: the host may have more (post-seal) entries, never fewer before the seal
            host_head = max(host_by_seq)
            if host_head < seal.get("seq", -1):
                findings.append(_f("host_copy", "host head is behind the seal", seq=host_head))

        # 6 order over the full host chain
        findings += verify_chain(host_chain, key0, run_id, nonce)
        findings += check_response_order(host_chain)

    # 7 custody --------------------------------------------------------------
    if custody is not None:
        findings += verify_custody(custody, host_pubkey_raw)

    # 8 supplement -----------------------------------------------------------
    sup = pkg / "supplement"
    if sup.exists():
        try:
            sealed = json.loads((pkg / "files" / "hashes.json").read_text())
            ok_hashes = {v.get("sha256") for v in sealed.get("files", {}).values()}
        except Exception:  # noqa: BLE001
            ok_hashes = set()
        for p in sup.rglob("*"):
            if p.is_file() and _sha256_file(p) not in ok_hashes:
                findings.append(_f("supplement", "copy does not match any sealed hash", path=str(p.relative_to(pkg))))

    return {"verdict": "PASS" if not findings else "FAIL", "findings": findings, "checked": checked}


def check_response_order(chain: list[dict]) -> list[Finding]:
    """Contain and restore may only happen after the seal receipt (S6)."""
    findings: list[Finding] = []
    first: dict[str, int] = {}
    for e in chain:
        k = e.get("kind")
        if k in RESPONSE_ORDER and k not in first:
            first[k] = e["seq"]
    if "contain" in first:
        if "seal" not in first:
            findings.append(_f("order", "contain without any seal", seq=first["contain"]))
        elif first["contain"] < first["seal"]:
            findings.append(_f("order", "contain happened before the seal", seq=first["contain"]))
        elif "receipt" not in first and not _has_timeout(chain):
            findings.append(_f("order", "contain without a receipt or a recorded time-out", seq=first["contain"]))
    if "restore" in first:
        if "seal" not in first or first["restore"] < first["seal"]:
            findings.append(_f("order", "restore happened before the seal", seq=first["restore"]))
    if "freeze" in first and "seal" in first and first["seal"] < first["freeze"]:
        findings.append(_f("order", "seal before freeze", seq=first["seal"]))
    return findings


def _has_timeout(chain: list[dict]) -> bool:
    return any(e.get("kind") == "receipt_timeout" for e in chain)


def verify_custody(records: list[dict], host_pubkey_raw: bytes) -> list[Finding]:
    findings: list[Finding] = []
    prev = "genesis"
    pub = Ed25519PublicKey.from_public_bytes(host_pubkey_raw)
    for i, rec in enumerate(records):
        if rec.get("prev") != prev:
            findings.append(_f("custody", "custody link broken", index=i))
            break
        try:
            pub.verify(base64.b64decode(rec.get("sig", "")), _canon({k: v for k, v in rec.items() if k != "sig"}))
        except Exception:  # noqa: BLE001
            findings.append(_f("custody", "custody signature does not verify", index=i))
            break
        prev = hashlib.sha256(_canon(rec)).hexdigest()
    return findings


# --------------------------------------------------------------- store glue
def verify_from_store(store_root: str | Path, run_id: str, pkg_id: str, use_system_tool: bool = True) -> dict:
    root = Path(store_root)
    keydir = root / "keys"
    key0 = (keydir / "runs" / f"{run_id}.key").read_bytes()
    nonce = (keydir / "runs" / f"{run_id}.nonce").read_text().strip()
    pub = (keydir / "host_ed25519.pub").read_bytes()
    rdir = root / "runs" / run_id

    def jl(p: Path):
        return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []

    return verify_package(
        rdir / "packages" / pkg_id,
        key0,
        nonce,
        pub,
        host_chain=jl(rdir / "chain.jsonl"),
        custody=jl(rdir / "custody.jsonl"),
        use_system_tool=use_system_tool,
    )


def verify_net_package(store_root: str | Path, run_id: str, net_pkg: str, use_system_tool: bool = True) -> dict:
    """Network witness package: own chain and key, manifest, and the joint seal
    that ties it to the agent's seal in the VM chain (host copy)."""
    root = Path(store_root)
    keydir = root / "keys"
    net_run = f"{run_id}-net"
    key0 = (keydir / "runs" / f"{net_run}.key").read_bytes()
    nonce = (keydir / "runs" / f"{net_run}.nonce").read_text().strip()
    pub = (keydir / "host_ed25519.pub").read_bytes()
    rdir = root / "runs" / run_id

    def jl(p: Path):
        return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []

    pkg = rdir / "net" / "packages" / net_pkg
    net_chain = jl(rdir / "net" / "chain.jsonl")
    res = verify_package(pkg, key0, nonce, pub, host_chain=None, custody=None, use_system_tool=use_system_tool)
    findings = [f for f in res["findings"] if f["check"] != "receipt"]  # the network package has no VM receipt
    seal = json.loads((pkg / "seal.json").read_bytes()) if (pkg / "seal.json").exists() else None
    findings += verify_chain(net_chain, key0, net_run, nonce)
    by_seq = {e.get("seq"): e for e in net_chain}
    if seal is not None and _h(by_seq.get(seal.get("seq"), {})) != _h(seal):
        findings.append(_f("net_chain", "network seal is not in the network chain"))
    custody = jl(rdir / "custody.jsonl")
    findings += verify_custody(custody, pub)
    joint = [c for c in custody if c.get("action") == "joint_seal" and c.get("details", {}).get("net_pkg") == net_pkg]
    if not joint:
        findings.append(_f("joint", "no joint-seal custody record for this network package"))
    else:
        d = joint[0]["details"]
        if seal is not None and d.get("net_seal_hash") != _h(seal):
            findings.append(_f("joint", "joint seal names a different network seal"))
        vm = d.get("vm_seal")
        if vm:
            vm_chain = {e.get("seq"): e for e in jl(rdir / "chain.jsonl")}
            if _h(vm_chain.get(vm.get("seq"), {})) != vm.get("hash"):
                findings.append(_f("joint", "joint seal names a VM seal that is not in the VM chain"))
            if (seal or {}).get("body", {}).get("vm_seal") != vm:
                findings.append(_f("joint", "network seal and joint record name different VM seals"))
    return {"verdict": "PASS" if not findings else "FAIL", "findings": findings, "checked": res["checked"],
            "joint_with_vm": bool(joint and joint[0]["details"].get("vm_seal"))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RansomGuard independent verifier")
    ap.add_argument("--store", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--pkg", required=True)
    args = ap.parse_args(argv)
    res = verify_from_store(args.store, args.run, args.pkg)
    print(json.dumps(res, indent=2))
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
