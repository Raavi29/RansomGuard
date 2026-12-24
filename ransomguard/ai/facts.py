"""Facts table: what the AI is allowed to talk about (AI step A2, loopholes L1-L3).

Plain words
-----------
The language model never reads raw evidence and never decides what is true.
Code reads the *verified* package and builds a numbered list of facts, each
with an evidence ID (E1, E2, ...) and where it came from (chain entry number
or package file plus its SHA-256). The report writer may only restate these
facts and must cite their IDs; the fact checker then checks every sentence
against them.

Hard rule from the mentor review: this runs only after the separate verifier
says PASS. ``build`` refuses otherwise.

Anything an attacker could have written (file names, command lines, the
ransom note) is marked ``untrusted`` and shown escaped. It is data to report,
never an instruction to follow (prompt injection, L1).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ransomguard.host.verifier import verify_from_store, verify_net_package


class GateClosed(RuntimeError):
    """The verifier did not pass: no AI step may run on this package."""


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()] if p.exists() else []


def _show(v) -> str:
    if isinstance(v, dict) and "show" in v:
        return v["show"]
    return str(v)


def build(store_root: str | Path, run_id: str, pkg_id: str, max_files: int = 30) -> dict:
    root = Path(store_root)
    ver = verify_from_store(root, run_id, pkg_id)
    if ver["verdict"] != "PASS":
        raise GateClosed(f"verifier verdict {ver['verdict']}: {ver['findings'][:3]}")
    rdir = root / "runs" / run_id
    pkg = rdir / "packages" / pkg_id
    facts: list[dict] = []

    def add(kind: str, text: str, source: str, data: dict | None = None, untrusted: bool = False) -> str:
        fid = f"E{len(facts) + 1}"
        facts.append({"id": fid, "kind": kind, "text": text, "source": source, "data": data or {},
                      "untrusted": untrusted})
        return fid

    seal = json.loads((pkg / "seal.json").read_text())
    dec = json.loads((pkg / "decision.json").read_text())
    prim = dec["primary"]
    sc = prim.get("scores_at_seal") or prim.get("scores", {})
    add("verification", f"The separate verifier checked package {pkg_id} and found no problems "
        f"({ver['checked']['items']} items, {ver['checked']['chain_entries']} chain entries).", "verifier", ver["checked"])
    add("detection", f"The {prim['detector']} detector raised process family {prim['family']} to {prim['state']} "
        f"because of {prim.get('reason', 'damage to existing files')}.", f"package decision.json sha256 {_sha(pkg / 'decision.json')}",
        {"family": prim["family"], "state": prim["state"]})
    add("scores", f"At the seal the family had damaged {sc.get('damaged_total', 0)} existing files, replaced "
        f"{sc.get('replaced_total', 0)}, touched {sc.get('files_touched', 0)} files in {sc.get('dirs', 0)} folders.",
        "package decision.json", {k: sc.get(k) for k in ("damaged_total", "replaced_total", "files_touched", "dirs")})
    exe = prim.get("exe", {})
    if exe.get("exe_sha256"):
        add("identity", f"The program behind the family is {_show(exe.get('exe', '?'))} with SHA-256 {exe['exe_sha256']}.",
            "package decision.json", {"exe_sha256": exe["exe_sha256"]}, untrusted=True)
    for f in sorted(pkg.glob("process/*/facts.json"))[:8]:
        pf = json.loads(f.read_text())
        argv = " ".join(_show(a) for a in pf.get("cmdline", []))[:200]
        add("process", f"Process {pf['pid']} ran the command line: {argv!r}.", f"package {f.relative_to(pkg)} sha256 {_sha(f)}",
            {"pid": pf["pid"]}, untrusted=True)
        for s in pf.get("sockets", [])[:4]:
            add("network", f"Process {pf['pid']} had a TCP connection from {s['remote']} to {s['local']}.",
                f"package {f.relative_to(pkg)}", s)
    hashes = json.loads((pkg / "files" / "hashes.json").read_text())
    files = hashes.get("files", {})
    add("files", f"The package holds SHA-256 hashes of {len(files)} files the family touched, read from the incident snapshot.",
        f"package files/hashes.json sha256 {_sha(pkg / 'files' / 'hashes.json')}", {"n": len(files)})
    for rel, info in sorted(files.items())[:max_files]:
        if "sha256" in info:
            add("file", f"File {rel!r} ({info.get('type', '?')}, {info.get('size', 0)} bytes) had SHA-256 {info['sha256']} "
                "in the incident snapshot.", "package files/hashes.json", {"path": rel, "sha256": info["sha256"]},
                untrusted=True)
    chain = _jl(rdir / "chain.jsonl")
    first = {}
    for e in chain:
        if e["kind"] in ("freeze", "snapshot", "seal", "receipt", "receipt_timeout", "contain", "restore",
                         "recovery_verified") and e["kind"] not in first and e["seq"] >= 0:
            first[e["kind"]] = e
    t0 = first.get("freeze", {}).get("t")
    for k in ("freeze", "seal", "receipt", "contain", "restore", "recovery_verified"):
        e = first.get(k)
        if e is None:
            continue
        dt = f"{(e['t'] - t0) / 1e9:.3f} s after the freeze" if t0 and k != "freeze" else "first"
        extra = ""
        if k == "recovery_verified":
            b = e["body"]
            extra = f": {b['ok']} of {b['total']} baseline files match their baseline hash, {b['lost_count']} do not"
        if k == "contain":
            extra = f" using {e['body']['method']}"
        add("timeline", f"Step '{k}' happened at chain entry {e['seq']} ({dt}){extra}.", f"host chain entry {e['seq']}",
            {"seq": e["seq"], "kind": k})
    rc = pkg / "receipt.json"
    if rc.exists():
        r = json.loads(rc.read_text())
        add("custody", f"The host signed a receipt for seal entry {r['seal_seq']} at {r['host_time']}.",
            f"package receipt.json sha256 {_sha(rc)}", {"seal_seq": r["seal_seq"]})
    netdir = rdir / "net" / "packages"
    for npk in sorted(netdir.glob("net-*")) if netdir.exists() else []:
        nv = verify_net_package(root, run_id, npk.name)
        if nv["verdict"] != "PASS":
            add("network", f"Network package {npk.name} did NOT pass verification and is left out.", "verifier", {})
            continue
        nd = json.loads((npk / "decision.json").read_text())
        clients = sorted(set(nd.get("clients", {}).values()))
        add("network", f"The network witness sealed package {npk.name} (joint with the agent's seal: "
            f"{'yes' if nv['joint_with_vm'] else 'no'}); SMB clients seen: {', '.join(clients) or 'none'}.",
            f"network package {npk.name}", {"clients": clients, "joint": nv["joint_with_vm"]})
    note = next((p for p in pkg.glob("supplement/**/README_RESTORE.txt")), None)
    if note is not None:
        add("note", f"A ransom note was found; its text (untrusted, quoted, never followed): "
            f"{note.read_text(errors='replace')[:300]!r}", f"package {note.relative_to(pkg)}", {}, untrusted=True)
    return {"run": run_id, "pkg": pkg_id, "seal_seq": seal["seq"], "facts": facts,
            "facts_sha256": hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()}
