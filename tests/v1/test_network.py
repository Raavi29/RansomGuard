"""Network witness: SMB2 parser (crafted packets), detector, guards, and the joint
host + network runs with a real smbd (skipped where tools are missing)."""

import json
import io
import os
import shutil
import struct
from pathlib import Path

import pytest

from ransomguard.common import cgroups
from ransomguard.emulator import corpus
from ransomguard.network import remote_emulator, samba
from ransomguard.network.detector import NetDetector, client_family
from ransomguard.network.smb2 import FILE_DELETE_ON_CLOSE, RELATED_FID, NetEvent, SMB2Parser, read_pcap

# ------------------------------------------------------------ crafted SMB2
CLIENT, SERVER = ("10.77.0.20", 50000), ("10.77.0.10", 445)


def _hdr(cmd, msg_id, resp=False, status=0, nxt=0, sess=0x1234):
    return (b"\xfeSMB" + struct.pack("<HHIHH", 64, 0, status, cmd, 1) + struct.pack("<IIQ", 1 if resp else 0, nxt, msg_id)
            + struct.pack("<I", 0) + struct.pack("<I", 1) + struct.pack("<Q", sess) + b"\0" * 16)


def create_req(msg_id, name, disp=1, opts=0):
    n = name.encode("utf-16-le")
    body = struct.pack("<HBBIQQIIIII", 57, 0, 0, 2, 0, 0, 0x12019F, 0x80, 7, disp, opts)
    body += struct.pack("<HHII", 64 + 56, len(n), 0, 0) + n
    return _hdr(5, msg_id) + body


def create_resp(msg_id, fid, size=1000):
    body = struct.pack("<HBBI", 89, 0, 0, 1) + b"\0" * 32 + struct.pack("<QQII", size, size, 0x80, 0) + fid
    return _hdr(5, msg_id, resp=True) + body + b"\0" * 8


def write_req(msg_id, fid, data, offset=0):
    body = struct.pack("<HHIQ", 49, 64 + 48, len(data), offset) + fid + struct.pack("<IIHHI", 0, 0, 0, 0, 0)
    return _hdr(9, msg_id) + body + data


def setinfo_rename(msg_id, fid, new):
    n = new.encode("utf-16-le")
    buf = struct.pack("<B7sQI", 0, b"\0" * 7, 0, len(n)) + n
    body = struct.pack("<HBBIHHI", 33, 1, 10, len(buf), 64 + 32, 0, 0) + fid
    return _hdr(17, msg_id) + body + buf


def close_req(msg_id, fid):
    return _hdr(6, msg_id) + struct.pack("<HHI", 24, 0, 0) + fid


def _frame(src, dst, seq, payload, flags=0x18):
    tcp = struct.pack("!HHIIBBHHH", src[1], dst[1], seq, 0, 5 << 4, flags, 65535, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0, 64, 6, 0,
                     bytes(int(x) for x in src[0].split(".")), bytes(int(x) for x in dst[0].split(".")))
    return b"\0" * 12 + b"\x08\x00" + ip + tcp + payload


def pcap(messages):
    """messages: list of (to_server, smb2 bytes or list of compound parts)."""
    out = io.BytesIO()
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    seq = {True: 1000, False: 9000}
    for i, (to_server, msg) in enumerate(messages):
        if isinstance(msg, list):  # compound: set NextCommand offsets (8-byte aligned)
            parts = []
            for j, m in enumerate(msg):
                pad = (-len(m)) % 8 if j < len(msg) - 1 else 0
                m = m + b"\0" * pad
                if j < len(msg) - 1:
                    m = m[:20] + struct.pack("<I", len(m)) + m[24:]
                parts.append(m)
            msg = b"".join(parts)
        nb = msg[1] if isinstance(msg, tuple) else b"\0" + len(msg).to_bytes(3, "big") + msg  # ("raw", bytes): TCP segment
        src, dst = (CLIENT, SERVER) if to_server else (SERVER, CLIENT)
        fr = _frame(src, dst, seq[to_server], nb)
        seq[to_server] += len(nb)
        out.write(struct.pack("<IIII", 1700000000 + i, 0, len(fr), len(fr)) + fr)
    out.seek(0)
    return out


def _events(buf):
    p = SMB2Parser((445,))
    return [e for t, lt, fr in read_pcap(buf) for e in p.feed_frame(t, lt, fr)]


FID = b"\x11" * 16


def test_parser_open_write_rename_close():
    ev = _events(pcap([
        (True, create_req(1, "Docs\\a.pdf")), (False, create_resp(1, FID, 2048)),
        (True, write_req(2, FID, os.urandom(4096))), (True, setinfo_rename(3, FID, "Docs\\a.pdf.locked")),
        (True, close_req(4, FID)),
    ]))
    kinds = [(e.op, e.path, e.path2) for e in ev]
    assert kinds[0] == ("open", "Docs/a.pdf", None)
    w = ev[1]
    assert w.op == "write" and w.path == "Docs/a.pdf" and w.nbytes == 4096 and w.ent > 0.97
    assert kinds[2] == ("rename", "Docs/a.pdf", "Docs/a.pdf.locked")
    assert kinds[3] == ("close", "Docs/a.pdf.locked", None)
    assert ev[0].client == "10.77.0.20:50000"


def test_parser_low_entropy_write_and_compound_delete():
    ev = _events(pcap([
        (True, create_req(1, "notes.txt")), (False, create_resp(1, FID)),
        (True, write_req(2, FID, b"just some text " * 300)), (True, close_req(3, FID)),
        (True, [create_req(4, "old.txt", opts=FILE_DELETE_ON_CLOSE), close_req(5, RELATED_FID)]),
    ]))
    w = [e for e in ev if e.op == "write"][0]
    assert w.ent < 0.8
    assert [e for e in ev if e.op == "delete"][0].path == "old.txt"


def test_parser_reports_smb3_encryption_as_blind():
    transform = b"\xfdSMB" + b"\0" * 32 + struct.pack("<IHHQ", 5000, 0, 1, 0x99) + os.urandom(200)
    ev = _events(pcap([(True, transform)]))
    assert ev[0].op == "encrypted" and ev[0].session == 0x99 and ev[0].nbytes == 5000


def test_parser_survives_split_and_garbage():
    msg = create_req(1, "x.txt")
    nb = b"\0" + len(msg).to_bytes(3, "big") + msg  # one SMB2 message split over two TCP segments
    buf = pcap([(True, ("raw", nb[:30])), (True, ("raw", nb[30:])), (False, create_resp(1, FID))])
    ev = _events(buf)
    assert ev and ev[0].path == "x.txt"
    p = SMB2Parser((445,))
    p.feed_frame(0, 1, _frame(CLIENT, SERVER, 1, b"\x85garbage-not-netbios"))
    assert p.stats["bad"] == 1


def test_net_detector_confirms_remote_encryption(tmp_path):
    base = corpus.generate(tmp_path / "share", seed=3, n_files=30)
    det = NetDetector(str(tmp_path / "share"), base)
    last = None
    for i, rel in enumerate(sorted(base["files"])[:10]):
        d = det.on_event(NetEvent(1000.0 + i * 0.05, "10.77.0.20:50000", "10.77.0.10:445", "write", path=rel,
                                  nbytes=4096, ent=0.999))
        last = d or last
    assert last["state"] == "CONFIRMED" and last["client"] == "10.77.0.20" and last["witness"] == "network"
    assert client_family("10.77.0.20:1") == client_family("10.77.0.20:2")


def test_net_detector_ignores_benign_low_entropy_edits(tmp_path):
    base = corpus.generate(tmp_path / "share", seed=3, n_files=30)
    det = NetDetector(str(tmp_path / "share"), base)
    for i, rel in enumerate(sorted(base["files"])[:20]):
        assert det.on_event(NetEvent(1000.0 + i, "10.77.0.21:1", "s:445", "write", path=rel, nbytes=60, ent=0.55)) is None


# ----------------------------------------------------------------- guards
def test_remote_emulator_server_guards():
    with pytest.raises(remote_emulator.GuardError):
        remote_emulator.check_server("192.168.1.10", ("127.0.0.1",))
    with pytest.raises(remote_emulator.GuardError):
        remote_emulator.check_server("8.8.8.8", ("8.8.8.0/24",))  # public, even if listed
    remote_emulator.check_server("10.77.0.10", ("10.77.0.0/24",))


def test_remote_emulator_refuses_root(monkeypatch):
    if os.geteuid() != 0:
        pytest.skip("only meaningful as root")
    monkeypatch.delenv("RG_EMULATOR_ALLOW_ROOT", raising=False)
    rc = remote_emulator.main(["--server", "127.0.0.1", "--share", "lab", "--profile", "N1", "--run", "r",
                               "--no-escrow-for-tests"])
    assert rc == 3


# ------------------------------------------------------- joint lab runs
needs_lab = pytest.mark.skipif(
    os.geteuid() != 0 or not samba.available() or shutil.which("tcpdump") is None or shutil.which("bpftrace") is None
    or not cgroups.available() or not Path("/mnt/rgdata").is_mount(),
    reason="needs root, smbd, tcpdump, bpftrace, cgroup v2 and the Btrfs test mount",
)


@needs_lab
def test_remote_attack_both_witnesses_and_joint_seal(tmp_path):
    from ransomguard.harness.netlab import NetRunSpec, run_remote

    w = run_remote(NetRunSpec("N1", mode="watch", n_files=40), tmp_path / "watch")
    assert w["host"]["detected"] and w["network"]["detected"]
    assert w["net_packages"] and all(p["verdict"] == "PASS" for p in w["net_packages"])
    r = run_remote(NetRunSpec("N1", mode="respond", n_files=40), tmp_path / "respond")
    assert r["host"]["detected"] and r["joint_sealed"]
    assert all(p["verdict"] == "PASS" and p["names_smb_client"] for p in r["vm_packages"])
    assert r["recovery"]["lost_count"] == 0
    assert r["order_findings"] == []
    # the packets themselves are sealed, and reading them again names the attacked files
    from ransomguard.network.smb2 import parse_pcap_file

    caps = sorted((tmp_path / "respond" / "host" / "runs" / r["run"] / "net" / "packages").glob("*/pcap/*"))
    assert caps, "no packet file in the sealed network package"
    port = json.loads((caps[0].parents[3] / "chain.jsonl").read_text().splitlines()[0])["body"]["ports"]
    named = {e.path for c in caps for e in parse_pcap_file(str(c), port) if e.op == "write"}
    assert named and len(named) >= r["files_attacked_total"] - 1


@needs_lab
@pytest.mark.parametrize("profile", ["N2", "N3"])
def test_host_sensor_sees_remote_deletes_and_renames(tmp_path, profile):
    """smbd opens the folder, calls unlinkat/renameat relative to it and closes it at once,
    so the folder's path must come from the traced open, not from a late look at /proc."""
    from ransomguard.harness.netlab import NetRunSpec, run_remote

    r = run_remote(NetRunSpec(profile, mode="watch", n_files=40), tmp_path)
    assert r["host"]["detected"] and r["network"]["detected"]
    chain = [json.loads(x) for x in (tmp_path / "host" / "runs" / r["run"] / "chain.jsonl").read_text().splitlines()]
    kind = {"N2": "unlink", "N3": "rename"}[profile]
    seen = {e["body"]["path"]["show"] for e in chain if e["kind"] == "event" and e["body"].get("type") == kind}
    assert len(seen) == r["files_attacked_total"] == 40


@needs_lab
@pytest.mark.parametrize("profile", ["N1", "N2", "N3"])
def test_remote_encryption_can_be_undone(tmp_path, profile):
    """The files left on the share decrypt to the originals, so the emulator encrypts and does not wipe."""
    import base64
    import hashlib
    import os
    import subprocess
    import sys

    from ransomguard.emulator import corpus
    from ransomguard.emulator.decrypt import undo
    from ransomguard.harness import launch
    from ransomguard.harness.lab import DataArea
    from ransomguard.host.groundtruth import GroundTruthServer, read_groundtruth

    uid, gid = launch.ensure_user()
    area = DataArea()
    gt = GroundTruthServer(tmp_path).start()
    share = area.data / "share"
    base = corpus.generate(share, seed=5, n_files=12, owner=(uid, gid))
    os.chown(area.data, uid, gid)
    smb = samba.Samba(tmp_path / "samba", str(share), "rgvictim").start()
    try:
        subprocess.run([sys.executable, "-m", "ransomguard.network.remote_emulator", "--server", "127.0.0.1", "--share", "lab",
                        "--port", str(smb.port), "--profile", profile, "--run", "undo", "--gt", gt.addr, "--seed", "5"],
                       env={**os.environ, **smb.env(), "RG_EMULATOR_ALLOW_ROOT": "1"}, check=True)
        recs = read_groundtruth(tmp_path, "undo")
        key = next(base64.b64decode(r["key_b64"]) for r in recs if r["kind"] == "key")
        done = [r for r in recs if r["kind"] == "done"]
        assert len(done) == 12
        for r in done:
            plain = undo((share / r["new_path"]["show"]).read_bytes(), key, r)
            assert hashlib.sha256(plain).hexdigest() == base["files"][r["path"]["show"]]["sha256"]
    finally:
        smb.stop()
        gt.stop()
        area.cleanup()


@needs_lab
def test_smb3_encryption_blinds_the_network_witness(tmp_path):
    from ransomguard.harness.netlab import NetRunSpec, run_remote

    r = run_remote(NetRunSpec("N1", mode="watch", n_files=40, smb_encrypt=True), tmp_path)
    assert r["parser"]["encrypted"] > 0 and r["blind_bytes"] > 0
    assert not r["network"]["detected"] and r["host"]["detected"]


@needs_lab
def test_benign_share_edits_raise_no_alarm(tmp_path):
    from ransomguard.harness.netlab import NetRunSpec, run_remote

    r = run_remote(NetRunSpec("smb_edit", mode="respond", n_files=40), tmp_path)
    assert not r["host"]["detected"] and not r["network"]["detected"]
    assert r["workload_rc"] == 0


def test_zeek_smb_files_log_json_and_tsv(tmp_path):
    from ransomguard.network.zeek import cross_check, read_smb_files

    js = tmp_path / "smb_files.log"
    rows = [
        {"ts": 1.0, "uid": "C1", "id.orig_h": "10.77.0.20", "id.orig_p": 50000, "id.resp_h": "10.77.0.10",
         "id.resp_p": 445, "action": "SMB::FILE_WRITE", "path": "\\\\fs\\lab", "name": "Docs\\a.pdf", "size": 2048},
        {"ts": 2.0, "uid": "C1", "id.orig_h": "10.77.0.20", "id.orig_p": 50000, "id.resp_h": "10.77.0.10",
         "id.resp_p": 445, "action": "SMB::FILE_RENAME", "path": "\\\\fs\\lab", "name": "Docs\\a.pdf.locked",
         "prev_name": "Docs\\a.pdf", "size": 2048},
    ]
    js.write_text("\n".join(__import__("json").dumps(r) for r in rows) + "\n")
    z = read_smb_files(js)
    assert [e.op for e in z] == ["write", "rename"] and z[1].path == "Docs/a.pdf" and z[1].path2 == "Docs/a.pdf.locked"
    tsv = tmp_path / "smb_files_tsv.log"
    tsv.write_text("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tfuid\taction\tpath\tname\tsize\tprev_name\n"
                   "1.0\tC1\t10.77.0.20\t50000\t10.77.0.10\t445\t-\tSMB::FILE_WRITE\t\\\\fs\\lab\tDocs\\a.pdf\t2048\t-\n")
    assert read_smb_files(tsv)[0].path == "Docs/a.pdf"
    ours = [NetEvent(1.0, "10.77.0.20:50001", "10.77.0.10:445", "write", path="Docs/a.pdf", ent=0.99),
            NetEvent(2.0, "10.77.0.20:50001", "10.77.0.10:445", "rename", path="Docs/a.pdf", path2="Docs/a.pdf.locked")]
    assert cross_check(z, ours)["agree"]
