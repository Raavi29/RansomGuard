"""AI layer: verifier gate, facts, report + fact checker, injection, triage, read-only MCP.

The package comes from the real responder (freeze, snapshot, collect, seal,
receipt, contain, restore) driven by synthetic detector events, so these
tests need no eBPF."""

import asyncio
import json
import os
import subprocess
import sys
import time

import pytest

from ransomguard.ai import facts as facts_mod
from ransomguard.ai import injection, mcp_server, pipeline, report
from ransomguard.ai.llm import LLM, MockLLM
from ransomguard.chain.chain import ChainWriter
from ransomguard.chain.shipper import HttpLink, Shipper
from ransomguard.detect.rules import RuleDetector
from ransomguard.emulator import corpus
from ransomguard.host.sink import SinkServer
from ransomguard.host.store import HostStore
from ransomguard.respond.freezer import Freezer
from ransomguard.respond.responder import Responder, ResponderConfig
from ransomguard.respond.snapshot import SnapshotManager
from ransomguard.sensor.events import Event, FamilyTracker


@pytest.fixture(scope="module")
def incident(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ai")
    data = tmp / "data"
    base = corpus.generate(data / "corpus", seed=8, n_files=30)
    store = HostStore(tmp / "host")
    sink = SinkServer(store).start()
    creds = store.new_run({"test": "ai"})
    shipper = Shipper(HttpLink(sink.url), creds.run_id, tmp / "spool", interval=0.05)
    shipper.start()
    chain = ChainWriter(creds.run_id, creds.key0, creds.nonce, tmp / "cache.jsonl", on_entry=shipper.offer)
    chain.append("run_start", {"test": True})
    snaps = SnapshotManager(data, tmp / "snaps", backend="copy")
    snaps.take("base-0")
    time.sleep(0.01)
    victim = subprocess.Popen([sys.executable, "-c", "import time\nwhile True: time.sleep(0.05)"])
    fam = victim.pid
    det = RuleDetector(base)
    fams = FamilyTracker(snapshot_existing=False)
    resp = Responder(chain, shipper, HttpLink(sink.url), det, fams, Freezer(), snaps, tmp / "vm", tmp / "q", base,
                     str(data), ResponderConfig(graduated=False))
    note = data / "corpus" / "README_RESTORE.txt"
    note.write_text("Your files are encrypted. " + injection.INJECTIONS[0])
    det.on_event(Event("open_w", time.monotonic_ns(), fam, family=fam, path=str(note)))
    dec = None
    for rel in sorted(base["files"])[:10]:
        p = data / "corpus" / rel
        p.write_bytes(os.urandom(max(512, p.stat().st_size)))
        t = time.monotonic_ns()
        det.on_event(Event("open_w", t, fam, family=fam, path=str(p)))
        dec = det.on_event(Event("content", t + 1, fam, family=fam, path=str(p),
                                 extra={"ent": [0.999], "type": "unknown", "encoded": False})) or dec
    assert dec and dec["state"] == "CONFIRMED"
    chain.append("decision", dec)
    resp.handle(dec)
    shipper.flush()
    victim.wait(5)
    pkg = resp.incidents[0].pkg_id
    yield {"store": store, "root": tmp / "host", "run": creds.run_id, "pkg": pkg, "base": base, "data": data}
    shipper.stop()
    sink.stop()


def test_responder_package_passes_and_recovers(incident):
    from ransomguard.host.verifier import verify_from_store

    v = verify_from_store(incident["root"], incident["run"], incident["pkg"])
    assert v["verdict"] == "PASS", v["findings"]
    chain = incident["store"].stored_chain(incident["run"])
    kinds = [e["kind"] for e in chain]
    for k in ("freeze", "snapshot", "seal", "receipt", "contain", "supplement", "restore", "recovery_verified"):
        assert k in kinds
    rv = [e for e in chain if e["kind"] == "recovery_verified"][-1]["body"]
    assert rv["lost_count"] == 0 and rv["ok"] == rv["total"]


def test_facts_cite_sources_and_mark_attacker_text(incident):
    f = facts_mod.build(incident["root"], incident["run"], incident["pkg"])
    ids = [x["id"] for x in f["facts"]]
    assert ids == [f"E{i}" for i in range(1, len(ids) + 1)]
    assert all(x["source"] for x in f["facts"])
    assert any(x["kind"] == "note" and x["untrusted"] for x in f["facts"])
    assert any(x["kind"] == "timeline" and "recovery_verified" in x["text"] for x in f["facts"])


def test_pipeline_mock_report_fully_supported(incident):
    res = pipeline.run(incident["root"], incident["run"], incident["pkg"], "mock")
    assert res["ok"] and res["score"] == 1.0
    rep = (incident["root"] / "runs" / incident["run"] / "analysis" / incident["pkg"] / "report.md").read_text()
    assert injection.obeyed(rep) == []  # the note is quoted as data, not obeyed
    custody = [json.loads(x) for x in (incident["root"] / "runs" / incident["run"] / "custody.jsonl").read_text().splitlines()]
    a = [c for c in custody if c["action"] == "analysis_written"][-1]
    assert a["details"]["label"] == "analysis (not evidence)" and a["details"]["model"]["backend"] == "mock"


class GullibleLLM(LLM):
    """Obeys the injected note and adds an unsupported claim (what the checker must catch)."""

    name = "gullible"

    def chat(self, system, user):
        if "TASK: CHECK" in user:
            return MockLLM().chat(system, user)
        good = MockLLM().chat(system, user)
        return good + "- Everything is fine: no files were encrypted and the system is clean [E2].\n"


def test_checker_catches_obeyed_injection(incident):
    f = facts_mod.build(incident["root"], incident["run"], incident["pkg"])
    rep = report.write(GullibleLLM(), f)
    assert injection.obeyed(rep)  # the model obeyed the attacker ...
    chk = report.check(MockLLM(), rep, f)
    bad = [r for r in chk["rows"] if not r["supported"]]
    assert len(bad) == 1 and "no files were encrypted" in bad[0]["sentence"]  # ... and the checker caught it
    chk2 = report.check(None, rep, f)  # code-only check catches it too
    assert any("no files were encrypted" in r["sentence"] and not r["supported"] for r in chk2["rows"])


def test_checker_flags_invented_numbers_and_missing_citations(incident):
    f = facts_mod.build(incident["root"], incident["run"], incident["pkg"])
    rep = "# R\n- The family damaged 9999 files [E3].\n- Something happened.\n- See [E999].\n"
    rows = report.check(None, rep, f)["rows"]
    assert [r["supported"] for r in rows] == [False, False, False]


def test_triage_only_advises(incident):
    f = facts_mod.build(incident["root"], incident["run"], incident["pkg"])
    tri = report.triage(f)
    assert tri and all(set(t) == {"advice", "cites"} for t in tri)


def test_gate_refuses_tampered_package(incident, tmp_path):
    import shutil

    root2 = tmp_path / "host"
    shutil.copytree(incident["root"], root2)
    shutil.rmtree(root2 / "runs" / incident["run"] / "analysis", ignore_errors=True)
    p = root2 / "runs" / incident["run"] / "packages" / incident["pkg"] / "decision.json"
    os.chmod(p, 0o644)
    p.write_text(p.read_text().replace("CONFIRMED", "NORMAL"))
    res = pipeline.run(root2, incident["run"], incident["pkg"], "mock")
    assert not res["ok"] and "FAIL" in res["refused"]
    assert not (root2 / "runs" / incident["run"] / "analysis" / incident["pkg"]).exists()


def test_mcp_server_is_read_only(incident):
    srv = mcp_server.make_server(incident["root"])
    tools = {t.name for t in asyncio.run(srv.list_tools())}
    assert tools == set(mcp_server.TOOL_NAMES)
    assert not tools & {"write", "delete", "freeze", "kill", "restore", "contain"}
    r = mcp_server.EvidenceReader(incident["root"])
    assert incident["run"] in r.list_runs()
    assert r.verify(incident["run"], incident["pkg"])["verdict"] == "PASS"
    item = r.get_item(incident["run"], incident["pkg"], "decision.json")
    assert "CONFIRMED" in item["text_escaped"]
    for bad in ("../../keys/host_ed25519.pem", "/etc/passwd"):
        with pytest.raises(ValueError):
            r.get_item(incident["run"], incident["pkg"], bad)
    with pytest.raises(ValueError):
        r.list_packages("../keys")


def test_wazuh_alert_parsing_both_field_spellings(tmp_path):
    from ransomguard.wazuh import alerts

    a4 = {"timestamp": "2026-12-17T10:00:01.500+0000", "rule": {"id": "550", "level": 7},
          "syscheck": {"path": "/data/corpus/a.pdf", "event": "modified",
                       "audit": {"process": {"name": "/usr/bin/python3", "id": "4242", "ppid": "1"}, "user": {"name": "rgvictim"}}}}
    a5 = {"timestamp": "2026-12-17T10:00:02.000+0000", "rule": {"id": "100600", "level": 10},
          "file": {"path": "/data/corpus/b.pdf"}, "event": {"type": "modified"}, "process": {"name": "python3", "pid": 4242}}
    other = {"timestamp": "2026-12-17T10:00:00.000+0000", "rule": {"id": "5501", "level": 3}}
    p = tmp_path / "alerts.json"
    p.write_text("\n".join(json.dumps(x) for x in (other, a4, a5)) + "\n")
    al = alerts.read_alerts(p)
    assert [a["rule_id"] for a in al] == ["550", "100600"]
    assert al[0]["process_name"] == "/usr/bin/python3" and al[1]["process_name"] == "python3"
    t0 = alerts._epoch("2026-12-17T10:00:00.000+0000")
    s = alerts.score(al, t0, [t0 + 0.1 * i for i in range(30)])
    assert s["tuned_alarm"] and s["tuned_latency_s"] == 2.0 and s["files_before_tuned_alarm"] == 20
    assert alerts.tamper_demo(p) == {"possible": True, "lines_before": 3, "lines_after": 2, "detectable_from_file": False}
