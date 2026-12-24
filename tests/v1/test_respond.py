"""M5-M7: freeze (cgroup v2), snapshots, per-file restore, recovery check."""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from ransomguard.common import cgroups
from ransomguard.emulator import corpus
from ransomguard.respond import collect, restore
from ransomguard.respond.freezer import Freezer, descendants
from ransomguard.respond.snapshot import SnapshotManager, is_btrfs_subvolume

BTRFS_MNT = Path("/mnt/rgdata")

needs_cgroup = pytest.mark.skipif(os.geteuid() != 0 or not cgroups.available(), reason="needs root and cgroup v2")

FORKER = r"""
import os, sys, time
# a family that keeps forking: each child forks again after a short pause
def spin(depth):
    while True:
        if depth < 3:
            if os.fork() == 0:
                spin(depth + 1)
        time.sleep(0.05)
spin(0)
"""


@needs_cgroup
def test_freeze_catches_forking_family_and_sigcont_cannot_undo_it():
    p = subprocess.Popen([sys.executable, "-c", FORKER])
    try:
        time.sleep(0.5)
        fz = Freezer(use_cgroup=True)
        r = fz.freeze(p.pid, {p.pid})
        assert r["ok"] and r["method"] == "cgroup2"
        members = set(r["pids"])
        assert p.pid in members and len(members) >= 4
        time.sleep(0.3)
        assert descendants({p.pid}) <= set(cgroups.members(fz.groups[p.pid]))  # nobody escaped
        for pid in members:  # R2: a helper sends SIGCONT; the cgroup freezer ignores it
            os.kill(pid, signal.SIGCONT)
        time.sleep(0.1)
        assert fz.is_frozen(p.pid)
        facts = collect.process_facts(p.pid)  # /proc still readable while frozen
        assert any("python" in a["show"] for a in facts["cmdline"])
        k = fz.kill(p.pid)
        assert k["left"] == []
        fz.cleanup(p.pid)
    finally:
        if p.poll() is None:
            p.kill()
        p.wait(5)


@needs_cgroup
def test_thaw_lets_a_benign_family_continue(tmp_path):
    out = tmp_path / "ticks"
    p = subprocess.Popen([sys.executable, "-c",
                          f"import time\nwhile True:\n open({str(out)!r},'a').write('x')\n time.sleep(0.02)"])
    try:
        time.sleep(0.3)
        fz = Freezer(use_cgroup=True)
        fz.freeze(p.pid, {p.pid})
        n1 = out.stat().st_size
        time.sleep(0.3)
        assert out.stat().st_size == n1  # frozen: no progress
        fz.thaw(p.pid)
        time.sleep(0.3)
        assert out.stat().st_size > n1
        fz.kill(p.pid)
        fz.cleanup(p.pid)
    finally:
        if p.poll() is None:
            p.kill()
        p.wait(5)


def test_memory_dump_of_own_child():
    p = subprocess.Popen([sys.executable, "-c", "x = b'RG-MEMORY-MARKER' * 1000\nimport time\ntime.sleep(30)"])
    try:
        time.sleep(0.5)
        data, index = collect.memory_dump(p.pid, cap_bytes=256 * 1024 * 1024)
        assert b"RG-MEMORY-MARKER" in data
        assert index and all("start" in i for i in index)
    finally:
        p.kill()
        p.wait(5)


# -------------------------------------------------------------- snapshots
@pytest.fixture(params=["btrfs", "copy"])
def snapdata(request, tmp_path):
    if request.param == "btrfs":
        if os.geteuid() != 0 or not BTRFS_MNT.is_mount():
            pytest.skip("needs a Btrfs test mount at /mnt/rgdata")
        tag = uuid.uuid4().hex[:8]
        data = BTRFS_MNT / f"t-{tag}"
        subprocess.run(["btrfs", "subvolume", "create", str(data)], check=True, capture_output=True)
        snaps = BTRFS_MNT / f"s-{tag}"
        yield data, snaps
        for s in sorted(snaps.glob("*")) if snaps.exists() else []:
            subprocess.run(["btrfs", "subvolume", "delete", str(s)], capture_output=True)
        shutil.rmtree(snaps, ignore_errors=True)
        subprocess.run(["btrfs", "subvolume", "delete", str(data)], capture_output=True)
    else:
        data = tmp_path / "data"
        data.mkdir()
        yield data, tmp_path / "snaps"


def test_snapshot_is_read_only_and_backend_is_recorded(snapdata):
    data, snapdir = snapdata
    corpus.generate(data / "corpus", seed=3, n_files=10)
    sm = SnapshotManager(data, snapdir)
    assert sm.backend == ("btrfs" if is_btrfs_subvolume(data) else "copy")
    s = sm.take("base-0")
    assert s["ok"]
    victim = next(p for p in (Path(s["path"]) / "corpus").rglob("*") if p.is_file())
    if os.geteuid() == 0 and sm.backend == "copy":
        pytest.skip("root ignores file modes on a plain copy; Btrfs case covers read-only")
    with pytest.raises(OSError):
        victim.write_text("tamper")


def test_slow_attack_restore_skips_poisoned_snapshot(snapdata):
    """S1: restore each file from the newest snapshot taken BEFORE the family first touched it.
    S3: files the family created go to quarantine. S5: untouched later good edits survive."""
    data, snapdir = snapdata
    base = corpus.generate(data / "corpus", seed=4, n_files=20)
    sm = SnapshotManager(data, snapdir)
    sm.take("base-0")
    files = sorted(base["files"])
    victims = [data / "corpus" / r for r in files[:4]]
    good_edit = data / "corpus" / files[10]

    first_touch = {}
    t_attack = time.monotonic_ns()
    for v in victims[:2]:  # first half of a slow attack
        first_touch[str(v)] = time.monotonic_ns()
        v.write_bytes(os.urandom(2048))
    time.sleep(0.01)
    sm.take("periodic-1")  # this snapshot is already poisoned for victims[0:2]
    for v in victims[2:]:
        first_touch[str(v)] = time.monotonic_ns()
        v.write_bytes(os.urandom(2048))
    note = data / "corpus" / "README_RESTORE.txt"
    note.write_text("synthetic note")
    first_touch[str(note)] = time.monotonic_ns()
    renamed = Path(str(victims[3]) + ".enc")
    os.rename(victims[3], renamed)
    first_touch[str(renamed)] = time.monotonic_ns()
    good_edit.write_text("a later, benign edit by another program")  # not the family

    originals = {os.path.normpath(os.path.join(base["root"], r)) for r in base["files"]}
    origin = {str(renamed): str(victims[3])}
    plan = restore.plan(first_touch, origin, originals, set(), sm)
    by_file = {a["file"]: a for a in plan["restore"]}
    assert all(by_file[str(v)]["snapshot"] == "base-0" for v in victims[:2])  # poisoned periodic-1 skipped
    assert by_file[str(victims[2])]["snapshot"] == "periodic-1"  # still clean for later victims
    assert plan["quarantine"] == [str(note)]
    assert t_attack > 0

    res = restore.execute(plan, sm, snapdir.parent / f"q-{uuid.uuid4().hex[:6]}")
    assert not res["failed"], res["failed"]
    assert len(res["restored"]) == 4 and len(res["quarantined"]) == 2  # note + renamed copy
    ver = restore.verify(base, base["root"], set(first_touch))
    assert ver["ok"] == ver["total"] - 1
    assert len(ver["lost"]) == 1 and "not touched by the suspect family" in ver["lost"][0]["reason"]
    assert good_edit.read_text().startswith("a later")  # S5: kept


def test_snapshot_area_full_is_reported(tmp_path):
    (tmp_path / "data").mkdir()
    sm = SnapshotManager(tmp_path / "data", tmp_path / "snaps", min_free_bytes=1 << 60)
    s = sm.take("x")
    assert not s["ok"] and s["error"] == "snapshot area full"


def test_hash_from_snapshot_never_follows_links(tmp_path):
    snap = tmp_path / "snap"
    (snap / "d").mkdir(parents=True)
    (snap / "d" / "a.txt").write_text("hello")
    os.symlink("/etc/shadow", snap / "d" / "evil.txt")
    out = collect.hash_from_snapshot(snap, Path("/data"), ["/data/d/a.txt", "/data/d/evil.txt", "/data/d/gone.txt",
                                                           "/etc/passwd"])
    f = out["files"]
    assert f["d/a.txt"]["sha256"]
    assert f["d/evil.txt"]["status"] == "symlink"
    assert f["d/gone.txt"]["status"] == "absent_in_snapshot"
    assert "../etc/passwd" not in f and len(f) == 3
    json.dumps(out)


def test_quarantine_never_moves_a_folder(tmp_path):
    """A file server opens folders too; a 'touched' folder must never be quarantined."""
    data = tmp_path / "data"
    base = corpus.generate(data / "share", seed=6, n_files=12)
    sm = SnapshotManager(data, tmp_path / "snaps")
    sm.take("base-0")
    folder = next(p for p in (data / "share").iterdir() if p.is_dir())
    created = data / "share" / "dropper.bin"
    created.write_bytes(b"x" * 100)
    touched = {str(folder): time.monotonic_ns(), str(created): time.monotonic_ns()}
    originals = {os.path.normpath(os.path.join(base["root"], r)) for r in base["files"]}
    plan = restore.plan(touched, {}, originals, set(), sm)
    res = restore.execute(plan, sm, tmp_path / "q")
    assert folder.is_dir() and not created.exists()
    assert len(res["quarantined"]) == 1
    assert restore.verify(base, base["root"])["lost"] == []
