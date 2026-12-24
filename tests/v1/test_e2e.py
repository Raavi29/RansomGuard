"""End to end on this machine: real eBPF sensor, real cgroup freezer, Btrfs
snapshots, agent as a separate process, emulator as the unprivileged victim
user, host sink, separate verifier. Skipped where the kernel features are
missing (run these inside the lab VM)."""

import json
import os
import shutil
from pathlib import Path

import pytest

from ransomguard.common import cgroups
from ransomguard.harness.lab import BTRFS_MNT, C_EMU, RunSpec, run_one

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or shutil.which("bpftrace") is None or not cgroups.available() or not BTRFS_MNT.is_mount()
    or not Path("/sys/kernel/tracing/events/syscalls").exists(),
    reason="needs root, bpftrace, tracefs, cgroup v2 and a Btrfs mount at /mnt/rgdata",
)


def _check_attack(res):
    assert res["detected"], res
    assert res["evidence_verified"], res["packages"]
    assert res["order_findings"] == []
    assert res["receipt"] and not res["receipt_timeout"]
    assert res["recovered_all"], res["recovery"]
    assert res["workload_rc"] == -9  # killed by containment
    assert res["files_touched_before_freeze"] < res["spec"]["n_files"]


def test_p1_python_scoring_path(tmp_path):
    res = run_one(RunSpec("P1", canaries=False, n_files=60), tmp_path)
    _check_attack(res)


def test_p4_c_emulator_with_canaries(tmp_path):
    if not C_EMU.exists():
        pytest.skip("C emulator not built (make -C ransomguard/emulator/c)")
    res = run_one(RunSpec("P4", emulator="c", canaries=True, n_files=60), tmp_path)
    _check_attack(res)


def test_p10_io_uring_is_seen(tmp_path):
    res = run_one(RunSpec("P10", canaries=False, n_files=60), tmp_path)
    _check_attack(res)


def test_benign_doc_editor_no_alarm(tmp_path):
    res = run_one(RunSpec("doc_editor", canaries=True, n_files=60), tmp_path)
    assert not res["false_positive"] and not res["suspicious"]
    assert res["workload_rc"] == 0
    assert res["packages"] == []


def test_p9_c_mmap_then_close_is_attributed_per_file(tmp_path):
    """The C emulator closes the fd right after mmap and reuses the same fd number for every
    file. The sensor once kept the first file's path for all of them (pilot, 23 Dec: missed).
    Without canaries the rules must see damage spread over many distinct files."""
    if not C_EMU.exists():
        pytest.skip("C emulator not built (make -C ransomguard/emulator/c)")
    res = run_one(RunSpec("P9", emulator="c", canaries=False, n_files=60), tmp_path)
    _check_attack(res)


def test_deep_check_proof_is_never_followed_by_a_thaw(tmp_path):
    """High CONFIRMED bar: the whole-file check proves the damage, so the family must not be released."""
    res = run_one(RunSpec("P1", n_files=60, canaries=False, seed=41,
                          thresholds={"suspicious_short": 14.0, "confirmed_short": 36.0,
                                      "suspicious_long": 14.0, "confirmed_long": 35.0}), tmp_path)
    chain = [json.loads(x) for x in (tmp_path / "host" / "runs" / res["run"] / "chain.jsonl").read_bytes().splitlines()]
    kinds = [e["kind"] for e in chain]
    assert "thaw" not in kinds and kinds.count("freeze") == 1
    assert res["detected"] and res["recovered_all"] and res["evidence_verified"]
