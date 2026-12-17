"""The AI pipeline after an incident: verify -> facts -> report -> check -> triage.

    python -m ransomguard.ai.pipeline --store host-store --run RUN --pkg PKG --backend mock
    python -m ransomguard.ai.pipeline ... --backend ollama --model qwen2.5:7b-instruct

Plain words
-----------
1. The separate verifier must say PASS, or nothing else runs (hard rule).
2. Code builds the facts table.
3. The model writes the report; the checker scores it; triage lists advice.
4. Everything is written under ``runs/<run>/analysis/<pkg>/`` on the host,
   and a signed custody record notes the model, the hashes of the facts,
   prompts and outputs. It is labelled analysis, never evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from ransomguard.ai import facts as facts_mod
from ransomguard.ai import llm as llm_mod
from ransomguard.ai import report as report_mod
from ransomguard.host.store import HostStore


def run(store_root: str | Path, run_id: str, pkg_id: str, backend: str = "mock", model: str | None = None,
        model_check: bool = True) -> dict:
    store = HostStore(store_root)
    try:
        facts = facts_mod.build(store_root, run_id, pkg_id)
    except facts_mod.GateClosed as exc:
        store.custody(run_id, "ai-pipeline", "ai_refused", {"pkg": pkg_id, "why": str(exc)[:300]})
        return {"ok": False, "refused": str(exc)}
    model_ = llm_mod.make(backend, model)
    rep = report_mod.write(model_, facts)
    chk = report_mod.check(model_ if model_check else None, rep, facts)
    tri = report_mod.triage(facts)
    out = Path(store_root) / "runs" / run_id / "analysis" / pkg_id
    out.mkdir(parents=True, exist_ok=True)
    files = {"facts.json": json.dumps(facts, indent=2), "report.md": rep, "check.json": json.dumps(chk, indent=2),
             "triage.json": json.dumps(tri, indent=2),
             "prompts.json": json.dumps({"writer": report_mod.SYSTEM_WRITER, "checker": report_mod.SYSTEM_CHECKER}, indent=2)}
    hashes = {}
    for name, text in files.items():
        (out / name).write_text(text)
        hashes[name] = hashlib.sha256(text.encode()).hexdigest()
    store.custody(run_id, "ai-pipeline", "analysis_written", {
        "pkg": pkg_id, "label": "analysis (not evidence)", "model": model_.info(), "hashes": hashes,
        "facts_sha256": facts["facts_sha256"], "score": chk["score"]})
    return {"ok": True, "dir": str(out), "score": chk["score"], "sentences": chk["sentences"], "triage": len(tri),
            "model": model_.info()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RansomGuard AI pipeline (after the seal, after the verifier)")
    ap.add_argument("--store", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--pkg", required=True)
    ap.add_argument("--backend", default="mock", choices=["mock", "ollama"])
    ap.add_argument("--model")
    ap.add_argument("--no-model-check", action="store_true")
    a = ap.parse_args(argv)
    res = run(a.store, a.run, a.pkg, a.backend, a.model, not a.no_model_check)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
