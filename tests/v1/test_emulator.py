"""M2: corpus, both emulators, every profile, guards, ground truth, decrypt."""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ransomguard.common.encoding import dec_path
from ransomguard.emulator import corpus, decrypt
from ransomguard.emulator.corpus import MARKER_NAME
from ransomguard.host.groundtruth import GroundTruthServer, read_groundtruth

REPO = Path(__file__).resolve().parents[2]
C_EMU = REPO / "ransomguard" / "emulator" / "c" / "rg_emulator2"
ENV = dict(os.environ, RG_EMULATOR_ALLOW_ROOT="1", PYTHONPATH=str(REPO))
PY_PROFILES = ["P1", "P2", "P3", "P4", "P5", "P5h", "P6", "P7", "P8", "P9", "P10", "P11"]


@pytest.fixture(scope="module")
def c_emulator():
    if not C_EMU.exists():
        r = subprocess.run(["make", "-C", str(C_EMU.parent)], capture_output=True, text=True)
        if r.returncode != 0:
            pytest.skip("cannot build C emulator: " + r.stderr[-300:])
    return C_EMU


@pytest.fixture
def lab(tmp_path):
    root = tmp_path / "data"
    target = root / "corpus"
    base = corpus.generate(target, seed=11, n_files=14)
    gt = GroundTruthServer(tmp_path / "host").start()
    yield {"root": root, "target": target, "base": base, "gt": gt, "store": tmp_path / "host"}
    gt.stop()


def _py(lab, profile, run, extra=()):
    cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(lab["target"]), "--profile", profile,
           "--run", run, "--gt", lab["gt"].addr, "--allowed-root", str(lab["root"]), "--delay", "0.01", *extra]
    return subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=120)


def _c(lab, profile, run, exe):
    cmd = [str(exe), "--target", str(lab["target"]), "--profile", profile, "--run", run, "--gt", lab["gt"].addr,
           "--allowed-root", str(lab["root"]), "--delay", "0.01"]
    return subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=120)


def _wait_end(lab, run, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        recs = read_groundtruth(lab["store"], run)
        if any(r["kind"] == "end" for r in recs):
            time.sleep(0.1)
            return read_groundtruth(lab["store"], run)
        time.sleep(0.05)
    return read_groundtruth(lab["store"], run)


def _check_encrypted_then_decrypt(lab, run):
    recs = _wait_end(lab, run)
    done = [r for r in recs if r["kind"] == "done"]
    n = len(lab["base"]["files"])
    assert len(done) == n, (len(done), n)
    assert any(r["kind"] == "key" for r in recs)
    changed = corpus.baseline_manifest(lab["target"])["files"]
    same = [k for k, v in changed.items() if k in lab["base"]["files"] and v["sha256"] == lab["base"]["files"][k]["sha256"]]
    assert not same, f"files left unencrypted: {same[:3]}"
    res = decrypt.decrypt_from_groundtruth(recs)
    assert all(r["ok"] for r in res), [r for r in res if not r["ok"]][:2]
    after = corpus.baseline_manifest(lab["target"])["files"]
    for k, v in lab["base"]["files"].items():
        assert after[k]["sha256"] == v["sha256"], k


@pytest.mark.parametrize("profile", PY_PROFILES)
def test_python_profiles_encrypt_and_decrypt(lab, profile):
    run = f"run-py-{profile}"
    r = _py(lab, profile, run, extra=["--local-log", str(lab["root"] / "fake-log.jsonl")] if profile == "P11" else [])
    assert r.returncode == 0, r.stderr
    _check_encrypted_then_decrypt(lab, run)


@pytest.mark.parametrize("profile", [p for p in PY_PROFILES])
def test_c_profiles_encrypt_and_decrypt(lab, profile, c_emulator):
    run = f"run-c-{profile}"
    r = _c(lab, profile, run, c_emulator)
    assert r.returncode == 0, r.stderr
    _check_encrypted_then_decrypt(lab, run)


def test_injection_in_half_the_notes(lab):
    for seed in (1, 2):
        run = f"run-note-{seed}"
        assert _py(lab, "P1", run, ["--seed", str(seed)]).returncode == 0
        recs = _wait_end(lab, run)
        note = [r for r in recs if r["kind"] == "note"][0]
        assert note["injected"] is (seed % 2 == 1)
        decrypt.decrypt_from_groundtruth(recs)


def test_groundtruth_survives_kill(lab):
    """V6: kill the emulator mid-run; every file it touched has an about_to record."""
    run = "run-kill"
    cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(lab["target"]), "--profile", "P6",
           "--run", run, "--gt", lab["gt"].addr, "--allowed-root", str(lab["root"]), "--delay", "0.15"]
    p = subprocess.Popen(cmd, env=ENV)
    time.sleep(1.2)
    p.send_signal(signal.SIGKILL)
    p.wait()
    time.sleep(0.3)
    recs = read_groundtruth(lab["store"], run)
    announced = {dec_path(r["path"]["raw"]) for r in recs if r["kind"] == "about_to"}
    now = corpus.baseline_manifest(lab["target"])["files"]
    touched = {str(lab["target"] / k) for k, v in lab["base"]["files"].items() if now.get(k, {}).get("sha256") != v["sha256"]}
    assert touched, "kill came too early"
    assert touched <= announced
    assert not any(r["kind"] == "end" for r in recs)


# ---------------------------------------------------------------- guards
def test_guard_marker(lab):
    (lab["target"] / MARKER_NAME).unlink()
    r = _py(lab, "P1", "run-g1")
    assert r.returncode == 3 and "marker" in r.stderr


def test_guard_marker_text(lab):
    (lab["target"] / MARKER_NAME).write_text("wrong")
    assert _py(lab, "P1", "run-g2").returncode == 3


def test_guard_outside_allowed_root(lab, tmp_path):
    other = tmp_path / "elsewhere"
    corpus.generate(other, n_files=2)
    cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(other), "--profile", "P1",
           "--run", "run-g3", "--gt", lab["gt"].addr, "--allowed-root", str(lab["root"])]
    r = subprocess.run(cmd, env=ENV, capture_output=True, text=True)
    assert r.returncode == 3 and "outside" in r.stderr


def test_guard_symlink_target(lab):
    link = lab["root"] / "link"
    link.symlink_to(lab["target"])
    cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(link), "--profile", "P1",
           "--run", "run-g4", "--gt", lab["gt"].addr, "--allowed-root", str(lab["root"])]
    assert subprocess.run(cmd, env=ENV, capture_output=True).returncode == 3


def test_guard_symlinked_file_not_followed(lab, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("do not touch")
    (lab["target"] / "Documents" / "evil.txt").symlink_to(secret)
    assert _py(lab, "P1", "run-g5").returncode == 0
    assert secret.read_text() == "do not touch"
    decrypt.decrypt_from_groundtruth(_wait_end(lab, "run-g5"))


def test_guard_file_cap(lab):
    r = _py(lab, "P1", "run-g6", ["--max-files", "3"])
    assert r.returncode == 3 and "cap" in r.stderr
    assert not any(r["kind"] == "about_to" for r in read_groundtruth(lab["store"], "run-g6"))


def test_guard_no_escrow(lab):
    cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(lab["target"]), "--profile", "P1",
           "--run", "run-g7", "--allowed-root", str(lab["root"])]
    r = subprocess.run(cmd, env=ENV, capture_output=True, text=True)
    assert r.returncode == 3 and "escrow" in r.stderr


def test_guard_refuses_root(lab):
    if os.geteuid() != 0:
        pytest.skip("needs root to test the root guard")
    env = dict(ENV)
    env.pop("RG_EMULATOR_ALLOW_ROOT")
    cmd = [sys.executable, "-m", "ransomguard.emulator.emulator", "--target", str(lab["target"]), "--profile", "P1",
           "--run", "run-g8", "--gt", lab["gt"].addr, "--allowed-root", str(lab["root"])]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    assert r.returncode == 3 and "root" in r.stderr


def test_c_guards(lab, c_emulator):
    (lab["target"] / MARKER_NAME).write_text("wrong")
    assert _c(lab, "P1", "run-cg", c_emulator).returncode == 3
    env = dict(ENV)
    env.pop("RG_EMULATOR_ALLOW_ROOT")
    if os.geteuid() == 0:
        r = subprocess.run([str(c_emulator), "--target", str(lab["target"]), "--profile", "P1", "--run", "x"],
                           env=env, capture_output=True, text=True)
        assert r.returncode == 3 and "root" in r.stderr
