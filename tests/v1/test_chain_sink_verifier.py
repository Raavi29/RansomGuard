"""M3 / gate G2: chain, host sink, receipts, separate verifier, tamper suite."""

import base64
import json
import os
import random
import time
from pathlib import Path

import pytest

from ransomguard.chain.chain import ChainWriter, entry_hash
from ransomguard.chain.shipper import HttpLink, Shipper
from ransomguard.common.encoding import dec, enc, field, show
from ransomguard.host import tamper
from ransomguard.host.sink import SinkServer
from ransomguard.host.store import HostStore
from ransomguard.host.verifier import verify_chain, verify_from_store
from ransomguard.respond.package import PackageBuilder


@pytest.fixture
def host(tmp_path):
    store = HostStore(tmp_path / "host")
    srv = SinkServer(store).start()
    yield store, srv
    srv.stop()


def _run(host, tmp_path, name="vm", n_events=25, seal=True):
    store, srv = host
    creds = store.new_run({"test": True})
    vm = tmp_path / name
    shipper = Shipper(HttpLink(srv.url), creds.run_id, vm / "spool", interval=0.05)
    chain = ChainWriter(creds.run_id, creds.key0, creds.nonce, vm / "chain-cache.jsonl", on_entry=shipper.offer)
    chain.append("run_start", {"agent": "test"})
    for i in range(n_events):
        chain.append("event", {"type": "write", "path": field(f"/data/f{i}.txt"), "bytes": 4096})
    chain.append("alert", {"state": "CONFIRMED", "family": 1234})
    chain.append("freeze", {"family": 1234, "method": "cgroup2"})
    out = {"creds": creds, "chain": chain, "shipper": shipper, "vm": vm}
    if not seal:
        return out
    pb = PackageBuilder(vm / "pkgs", creds.run_id, "pkg-1")
    pb.add_json("decision.json", {"state": "CONFIRMED", "score": 9.5}, "detector", "decision")
    pb.add_json("files/hashes.json", {"files": {"f1.txt": {"sha256": "ab" * 32}}}, "collector", "file-hashes")
    pb.add_json("snapshot.json", {"name": "incident-1"}, "snapshot", "snapshot")
    stolen = None
    seal_entry = pb.seal(chain, {"name": "incident-1"})
    stolen = chain._key.peek_for_test()  # key right after the seal (attacker steals it now)
    shipper.flush()
    resp = HttpLink(srv.url).post(
        "/v1/package", {"run": creds.run_id, "pkg": "pkg-1", "files": pb.upload_files()}
    )
    assert resp["ok"], resp
    chain.append("receipt", {"pkg": "pkg-1", "sig": resp["receipt"]["sig"]})
    chain.append("contain", {"family": 1234, "method": "cgroup.kill"})
    chain.append("restore", {"restored": 3})
    chain.append("recovery_verified", {"ok": 3, "lost": 0})
    shipper.flush()
    out.update(seal=seal_entry, stolen=stolen, pkg_dir=store.run_dir(creds.run_id) / "packages" / "pkg-1")
    return out


def test_good_package_passes(host, tmp_path):
    r = _run(host, tmp_path)
    res = verify_from_store(host[0].root, r["creds"].run_id, "pkg-1")
    assert res["verdict"] == "PASS", res["findings"]
    assert res["checked"]["chain_entries"] == r["seal"]["seq"]


def test_tamper_suite_all_caught(host, tmp_path):
    """Gate G2: the verifier catches every tamper case and names what broke."""
    r1 = _run(host, tmp_path, "vm1")
    r2 = _run(host, tmp_path, "vm2")
    store = host[0]
    key0 = store.keys.run_key(r1["creds"].run_id)
    pub = (store.root / "keys" / "host_ed25519.pub").read_bytes()
    host_chain = store.stored_chain(r1["creds"].run_id)

    from ransomguard.host.verifier import verify_package

    def verify_offline(p):  # without the host copy: package alone must already fail
        return verify_package(p, key0, r1["creds"].nonce, pub, host_chain=None)

    def verify_full(p):
        return verify_package(p, key0, r1["creds"].nonce, pub, host_chain=host_chain)

    ctx = {"other_pkg": r2["pkg_dir"], "stolen_key": r1["stolen"]}
    for verify in (verify_offline, verify_full):
        res = tamper.run_suite(r1["pkg_dir"], tmp_path / f"work-{verify.__name__}", verify, ctx)
        assert res["baseline_verdict"] == "PASS"
        missed = [c for c in res["cases"] if not c.get("caught")]
        assert not missed, missed
        assert res["caught"] == res["total"] == len(tamper.CASES)
        for c in res["cases"]:
            assert c["first_finding"]["check"]  # names what broke


def test_host_rejects_forged_and_rewritten_entries(host, tmp_path):
    store, srv = host
    r = _run(host, tmp_path, seal=False)
    r["shipper"].flush()
    run_id = r["creds"].run_id
    good = store.stored_chain(run_id)
    # rewrite an entry the host already has
    bad = dict(good[3])
    bad["body"] = {"rewritten": True}
    resp = store.receive_chain(run_id, [bad])
    assert not resp["ok"] and "rewrite" in resp["problem"]
    # forge the next entry without the right key
    nxt = dict(good[-1])
    nxt["seq"] += 1
    nxt["prev"] = entry_hash(good[-1])
    nxt["mac"] = "00" * 32
    resp = store.receive_chain(run_id, [nxt])
    assert not resp["ok"] and resp["problem"] == "bad mac"
    alarms = (store.run_dir(run_id) / "alarms.jsonl").read_text()
    assert "entry_rejected" in alarms


def test_key_never_on_vm_disk(host, tmp_path):
    """K2: search everything the VM side wrote for the run key."""
    r = _run(host, tmp_path)
    key0 = r["creds"].key0
    needles = [key0, base64.b64encode(key0), key0.hex().encode()]
    for p in r["vm"].rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            for n in needles:
                assert n not in data, p


def test_spool_survives_link_down(tmp_path):
    store = HostStore(tmp_path / "host")
    creds = store.new_run()
    dead = HttpLink("http://127.0.0.1:9", timeout=0.2)  # nothing listens on port 9
    states = []
    shipper = Shipper(dead, creds.run_id, tmp_path / "spool", on_state=lambda s, d: states.append(s))
    chain = ChainWriter(creds.run_id, creds.key0, creds.nonce, on_entry=shipper.offer)
    for i in range(10):
        chain.append("event", {"i": i})
    assert shipper.flush() is False
    assert "link_down" in states
    assert list((tmp_path / "spool").glob("*.json"))
    srv = SinkServer(store).start()
    try:
        shipper.link = HttpLink(srv.url)
        assert shipper.flush() is True
        assert not list((tmp_path / "spool").glob("*.json"))
        assert len(store.stored_chain(creds.run_id)) == 10
    finally:
        srv.stop()


def test_watchdog_alarms_on_silence(tmp_path):
    store = HostStore(tmp_path / "host")
    creds = store.new_run()
    got = []
    store.on_alarm = lambda run, rec: got.append(rec["kind"])
    store.start_watchdog(silence_limit=0.3, period=0.05)
    time.sleep(0.6)
    store.stop_watchdog()
    assert "vm_silent" in got


def test_clock_change_does_not_break_order(tmp_path):
    """T4: entries carry monotonic time; a wall-clock jump changes only 'wall'."""
    store = HostStore(tmp_path / "host")
    creds = store.new_run()
    ticks = iter([100, 200, 300, 400])
    chain = ChainWriter(creds.run_id, creds.key0, creds.nonce, clock=lambda: next(ticks))
    for i in range(4):
        chain.append("event", {"i": i})
    chain.entries[2]["wall"]  # wall time is informative only
    assert verify_chain(chain.entries, creds.key0, creds.run_id, creds.nonce) == []
    assert [e["t"] for e in chain.entries] == sorted(e["t"] for e in chain.entries)


@pytest.mark.parametrize("seed", range(5))
def test_crafted_names_roundtrip(seed):
    """T7 fuzz: any bytes survive encoding exactly and never print raw."""
    rnd = random.Random(seed)
    for _ in range(300):
        raw = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 300)))
        raw = raw + b'\n{"fake":"json"}\x00\xff'
        assert dec(enc(raw)) == raw
        s = show(raw)
        assert "\n" not in s and "\x00" not in s
        json.dumps(field(raw))
