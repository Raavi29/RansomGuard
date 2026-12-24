"""Tamper suite (milestone M3, gate G2; loopholes T1, T3, T7, K1, K3).

Plain words
-----------
We attack our own evidence on purpose. Each case below copies a good, sealed
package and breaks it in one specific way. The verifier must say FAIL and
point at what broke. The share of cases caught is the "tamper evidence"
metric (RQ1). The same edits can be applied to Wazuh's stored alerts for the
comparison (see ``ransomguard/wazuh/compare.py``).

Every case works on a COPY. The real package is never changed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
from pathlib import Path
from typing import Callable

from ransomguard.host import verifier as V


def _read_chain(pkg: Path) -> list[dict]:
    return [json.loads(x) for x in (pkg / "chain.jsonl").read_bytes().splitlines() if x.strip()]


def _write_chain(pkg: Path, entries: list[dict]) -> None:
    (pkg / "chain.jsonl").write_bytes(b"".join(V._canon(e) + b"\n" for e in entries))


def _refresh_manifest(pkg: Path, rel: str) -> None:
    """What a clever attacker does next: fix the manifest hash for the edited file."""
    m = json.loads((pkg / "manifest.json").read_bytes())
    for it in m["items"]:
        if it["path"] == rel:
            data = (pkg / rel).read_bytes()
            it["sha256"] = hashlib.sha256(data).hexdigest()
            it["size"] = len(data)
    (pkg / "manifest.json").write_bytes(json.dumps(m, indent=2, sort_keys=True).encode())


def _pick(entries: list[dict]) -> int:
    return max(1, len(entries) // 2)


# each case: (name, what it does, function(pkg_dir, context) -> None)
def case_edit_entry(pkg: Path, ctx: dict) -> None:
    e = _read_chain(pkg)
    i = _pick(e)
    e[i]["body"] = {**e[i].get("body", {}), "tampered": True}
    _write_chain(pkg, e)
    _refresh_manifest(pkg, "chain.jsonl")


def case_delete_entry(pkg: Path, ctx: dict) -> None:
    e = _read_chain(pkg)
    del e[_pick(e)]
    _write_chain(pkg, e)
    _refresh_manifest(pkg, "chain.jsonl")


def case_reorder(pkg: Path, ctx: dict) -> None:
    e = _read_chain(pkg)
    i = _pick(e)
    e[i], e[i - 1] = e[i - 1], e[i]
    _write_chain(pkg, e)
    _refresh_manifest(pkg, "chain.jsonl")


def case_truncate(pkg: Path, ctx: dict) -> None:
    e = _read_chain(pkg)
    _write_chain(pkg, e[: max(1, len(e) - 3)])
    _refresh_manifest(pkg, "chain.jsonl")


def case_rollback(pkg: Path, ctx: dict) -> None:
    """Swap in an older but valid prefix and drop the seal claims about the rest."""
    e = _read_chain(pkg)
    _write_chain(pkg, e[: len(e) // 2])
    _refresh_manifest(pkg, "chain.jsonl")


def case_replay_other_run(pkg: Path, ctx: dict) -> None:
    other = ctx.get("other_pkg")
    if other is None:
        raise RuntimeError("needs another run's package")
    shutil.copyfile(Path(other) / "chain.jsonl", pkg / "chain.jsonl")
    _refresh_manifest(pkg, "chain.jsonl")


def case_swap_artifact(pkg: Path, ctx: dict) -> None:
    target = pkg / "decision.json"
    target.write_bytes(b'{"state": "NORMAL", "note": "nothing to see"}')


def case_swap_artifact_and_manifest(pkg: Path, ctx: dict) -> None:
    (pkg / "decision.json").write_bytes(b'{"state": "NORMAL", "note": "nothing to see"}')
    _refresh_manifest(pkg, "decision.json")


def case_forge_with_stolen_key(pkg: Path, ctx: dict) -> None:
    """The attacker stole the CURRENT key (at the seal) and rewrites an earlier entry.

    With the stolen key they can stamp entries from the seal onward, but the
    entry they change is earlier, where they would need an older key that no
    longer exists anywhere in the VM.
    """
    stolen: bytes = ctx["stolen_key"]  # key at index = seal seq
    e = _read_chain(pkg)
    i = _pick(e)
    e[i]["body"] = {"forged": True}
    body = {k: v for k, v in e[i].items() if k != "mac"}
    e[i]["mac"] = hmac.new(stolen, V._canon(body), hashlib.sha256).hexdigest()
    for j in range(i + 1, len(e)):
        e[j]["prev"] = V._h(e[j - 1])
        body = {k: v for k, v in e[j].items() if k != "mac"}
        e[j]["mac"] = hmac.new(stolen, V._canon(body), hashlib.sha256).hexdigest()
    _write_chain(pkg, e)
    _refresh_manifest(pkg, "chain.jsonl")


def case_crafted_name(pkg: Path, ctx: dict) -> None:
    m = json.loads((pkg / "manifest.json").read_bytes())
    m["items"].append({"path": "../../etc/passwd", "sha256": "0" * 64, "size": 0})
    (pkg / "manifest.json").write_bytes(json.dumps(m).encode())


def case_forged_receipt(pkg: Path, ctx: dict) -> None:
    r = json.loads((pkg / "receipt.json").read_bytes())
    r["host_time"] = "2020-01-01T00:00:00+00:00"
    (pkg / "receipt.json").write_bytes(json.dumps(r).encode())


def case_edit_seal(pkg: Path, ctx: dict) -> None:
    s = json.loads((pkg / "seal.json").read_bytes())
    s["body"]["snapshot"] = {"name": "fake"}
    (pkg / "seal.json").write_bytes(json.dumps(s).encode())


def case_extra_file(pkg: Path, ctx: dict) -> None:
    (pkg / "process").mkdir(exist_ok=True)
    (pkg / "process" / "planted.txt").write_bytes(b"planted later")


CASES: list[tuple[str, str, Callable[[Path, dict], None]]] = [
    ("edit_entry", "change one entry's body and fix the manifest", case_edit_entry),
    ("delete_entry", "delete one entry", case_delete_entry),
    ("reorder", "swap two neighbouring entries", case_reorder),
    ("truncate", "cut off the last entries", case_truncate),
    ("rollback", "swap in an older, shorter copy", case_rollback),
    ("replay_other_run", "put in a valid chain from another run", case_replay_other_run),
    ("swap_artifact", "replace a collected file", case_swap_artifact),
    ("swap_artifact_fix_manifest", "replace a file and fix its manifest hash", case_swap_artifact_and_manifest),
    ("forge_with_stolen_key", "rewrite an earlier entry with the key stolen at seal time", case_forge_with_stolen_key),
    ("crafted_name", "add a path-traversal name to the manifest", case_crafted_name),
    ("forged_receipt", "edit the host receipt", case_forged_receipt),
    ("edit_seal", "edit the seal entry", case_edit_seal),
    ("extra_file", "plant an unlisted file in the package", case_extra_file),
]


def run_suite(
    pkg_dir: str | Path,
    workdir: str | Path,
    verify: Callable[[Path], dict],
    ctx: dict | None = None,
) -> dict:
    """Apply every case to a fresh copy and verify. Returns per-case results."""
    pkg_dir, workdir = Path(pkg_dir), Path(workdir)
    ctx = ctx or {}
    results = []
    base = verify(pkg_dir)
    for name, what, fn in CASES:
        copy = workdir / f"tamper-{name}"
        if copy.exists():
            shutil.rmtree(copy)
        shutil.copytree(pkg_dir, copy)
        for p in copy.rglob("*"):
            if p.is_file():
                p.chmod(0o644)
        try:
            fn(copy, ctx)
        except RuntimeError as exc:
            results.append({"case": name, "what": what, "skipped": str(exc)})
            continue
        res = verify(copy)
        results.append(
            {
                "case": name,
                "what": what,
                "caught": res["verdict"] == "FAIL",
                "first_finding": res["findings"][0] if res["findings"] else None,
            }
        )
    done = [r for r in results if "caught" in r]
    return {
        "baseline_verdict": base["verdict"],
        "cases": results,
        "caught": sum(r["caught"] for r in done),
        "total": len(done),
    }
