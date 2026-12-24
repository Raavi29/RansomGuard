"""Benign hard cases (milestone M2, loopholes F1 to F3).

Plain words
-----------
A detector that fires on every big write is useless. These are ordinary jobs
that write a lot, often compressed or encrypted data, so they look a bit like
ransomware. RansomGuard must stay quiet on them, or at least only pause them
briefly. Each one runs offline (the victim VM has no internet).

The hardest case is ``gzip_r``: ``gzip -r`` replaces every original with a
compressed copy, which is almost exactly what ransomware does. The paper
reports it separately instead of pretending it can be told apart.

Each workload sends ground truth too: which files it changed on purpose, so a
restore that throws away these edits is counted as "benign changes lost".
"""

from __future__ import annotations

import argparse
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from ransomguard.emulator.gtclient import GroundTruth


def _run(cmd: list[str], cwd: Path | None = None, input: bytes | None = None) -> int:
    return subprocess.run(cmd, cwd=cwd, input=input, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def _have(tool: str) -> bool:
    return shutil.which(tool) is not None


def _files(target: Path, exts: tuple[str, ...] | None = None) -> list[Path]:
    out = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and not p.is_symlink() and not any(x.startswith(".rg") for x in p.relative_to(target).parts):
            if p.name.startswith(".ransomguard") or p.name.startswith("README_RESTORE"):
                continue
            if exts is None or p.suffix in exts:
                out.append(p)
    return out


def tar_gzip(target: Path, work: Path, gt: GroundTruth) -> dict:
    out = work / "backup.tar.gz"
    gt.send("benign_new", path=gt.path(out))
    return {"rc": _run(["tar", "czf", str(out), "-C", str(target), "."])}


def gzip_r(target: Path, work: Path, gt: GroundTruth) -> dict:
    """In-place compression of user files: the known hardest case."""
    sub = target / "Documents"
    for p in _files(sub):
        gt.send("benign_edit", path=gt.path(p), how="replaced by .gz")
    return {"rc": _run(["gzip", "-r", str(sub)])}


def zip_folder(target: Path, work: Path, gt: GroundTruth) -> dict:
    out = work / "docs.zip"
    gt.send("benign_new", path=gt.path(out))
    return {"rc": _run(["zip", "-r", "-q", str(out), "."], cwd=target)}


def gpg_many(target: Path, work: Path, gt: GroundTruth) -> dict:
    """User encryption on purpose: new .gpg files beside the originals (F2)."""
    if not _have("gpg"):
        return {"skipped": "gpg not installed"}
    home = work / ".gnupg"
    home.mkdir(mode=0o700, exist_ok=True)
    rc = 0
    for p in _files(target)[:40]:
        out = p.with_name(p.name + ".gpg")
        gt.send("benign_new", path=gt.path(out))
        rc |= _run(["gpg", "--homedir", str(home), "--batch", "--yes", "--pinentry-mode", "loopback",
                    "--passphrase", "lab-passphrase", "--symmetric", "-o", str(out), str(p)])
    return {"rc": rc}


def encrypted_backup(target: Path, work: Path, gt: GroundTruth) -> dict:
    """restic if present (encrypted, deduplicated backup), else tar | openssl."""
    if _have("restic"):
        repo = work / "restic-repo"
        env = dict(os.environ, RESTIC_PASSWORD="lab-passphrase")
        subprocess.run(["restic", "init", "--repo", str(repo)], env=env, capture_output=True)
        r = subprocess.run(["restic", "backup", "--repo", str(repo), str(target)], env=env, capture_output=True)
        return {"rc": r.returncode, "tool": "restic"}
    out = work / "backup.tar.enc"
    tar = subprocess.Popen(["tar", "c", "-C", str(target), "."], stdout=subprocess.PIPE)
    r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-pass", "pass:lab", "-out", str(out)], stdin=tar.stdout)
    tar.wait()
    return {"rc": r.returncode, "tool": "tar+openssl"}


def git_work(target: Path, work: Path, gt: GroundTruth) -> dict:
    src = work / "repo-src"
    src.mkdir(exist_ok=True)
    for p in _files(target, (".txt", ".md", ".csv", ".json"))[:60]:
        shutil.copy2(p, src / p.name)
    env_cmds = [
        ["git", "init", "-q"],
        ["git", "-c", "user.email=lab@example.invalid", "-c", "user.name=lab", "add", "-A"],
        ["git", "-c", "user.email=lab@example.invalid", "-c", "user.name=lab", "commit", "-q", "-m", "lab"],
    ]
    rc = 0
    for c in env_cmds:
        rc |= _run(c, cwd=src)
    rc |= _run(["git", "clone", "-q", str(src), str(work / "repo-clone")])
    rc |= _run(["git", "gc", "-q", "--aggressive"], cwd=work / "repo-clone")
    return {"rc": rc}


def package_install(target: Path, work: Path, gt: GroundTruth) -> dict:
    """Offline proxy for installing software: build a virtualenv (thousands of files)."""
    return {"rc": _run([sys.executable, "-m", "venv", str(work / "venv")])}


def media_encode(target: Path, work: Path, gt: GroundTruth) -> dict:
    if not _have("ffmpeg"):
        return {"skipped": "ffmpeg not installed"}
    out = work / "clip.mp4"
    gt.send("benign_new", path=gt.path(out))
    return {"rc": _run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "testsrc=duration=8:size=640x360:rate=25",
                        "-c:v", "mpeg4", str(out)])}


def sqlite_bulk(target: Path, work: Path, gt: GroundTruth) -> dict:
    db = work / "bulk.sqlite"
    con = sqlite3.connect(db)
    con.execute("create table if not exists t (id integer primary key, a text, b blob)")
    rnd = random.Random(5)
    for _ in range(20):
        con.executemany("insert into t(a, b) values (?, ?)", [(str(rnd.random()), os.urandom(64)) for _ in range(2000)])
        con.commit()
    con.close()
    return {"rc": 0}


def doc_editor(target: Path, work: Path, gt: GroundTruth) -> dict:
    """A script that edits many documents in place (benign edits to keep, S5)."""
    n = 0
    for p in _files(target, (".txt", ".md", ".csv"))[:30]:
        gt.send("benign_edit", path=gt.path(p), how="appended a line")
        with open(p, "a") as f:
            f.write(f"edited by the lab editor at {time.time():.0f}\n")
        n += 1
        time.sleep(0.02)
    return {"rc": 0, "edited": n}


def xz_inplace(target: Path, work: Path, gt: GroundTruth) -> dict:
    """Replace every document in one folder by its .xz copy (like gzip_r, other tool, other folder)."""
    sub = target / "Work"
    files = _files(sub)
    for p in files:
        gt.send("benign_edit", path=gt.path(p), how="replaced by .xz")
    return {"rc": _run(["xz", *map(str, files)]) if files else 0}


def sed_inplace(target: Path, work: Path, gt: GroundTruth) -> dict:
    """Search and replace over all text files: sed writes a temp file and renames it over the original."""
    files = _files(target, (".txt", ".md", ".csv"))
    for p in files:
        gt.send("benign_edit", path=gt.path(p), how="sed -i")
    return {"rc": _run(["sed", "-i", "s/report/summary/g", *map(str, files)])}


def bulk_rename(target: Path, work: Path, gt: GroundTruth) -> dict:
    """Give many files a new extension without changing their content."""
    n = 0
    for p in _files(target, (".txt", ".md"))[:40]:
        gt.send("benign_edit", path=gt.path(p), how="renamed to .bak")
        p.rename(p.with_suffix(p.suffix + ".bak"))
        n += 1
        time.sleep(0.01)
    return {"rc": 0, "renamed": n}


def photo_reencode(target: Path, work: Path, gt: GroundTruth) -> dict:
    """Shrink every picture in place (write a temp file, rename it over the original)."""
    if not _have("ffmpeg"):
        return {"skipped": "ffmpeg not installed"}
    rc = 0
    for p in _files(target, (".png",)):
        gt.send("benign_edit", path=gt.path(p), how="re-encoded")
        tmp = p.with_name(p.stem + ".tmp.png")
        r = _run(["ffmpeg", "-loglevel", "error", "-y", "-i", str(p), "-vf", "scale=iw/2:-1", str(tmp)])
        rc |= r
        if r == 0:
            tmp.rename(p)
    return {"rc": rc}


def copy_folder(target: Path, work: Path, gt: GroundTruth) -> dict:
    """Plain copy of the whole folder (backup without compression)."""
    return {"rc": _run(["cp", "-a", str(target), str(work / "copy")])}


def idle(target: Path, work: Path, gt: GroundTruth, seconds: float = 10.0) -> dict:
    time.sleep(seconds)
    return {"rc": 0}


WORKLOADS = {
    "tar_gzip": tar_gzip,
    "gzip_r": gzip_r,
    "zip": zip_folder,
    "gpg_many": gpg_many,
    "encrypted_backup": encrypted_backup,
    "git": git_work,
    "package_install": package_install,
    "media_encode": media_encode,
    "sqlite_bulk": sqlite_bulk,
    "doc_editor": doc_editor,
    "xz_inplace": xz_inplace,
    "sed_inplace": sed_inplace,
    "bulk_rename": bulk_rename,
    "photo_reencode": photo_reencode,
    "copy_folder": copy_folder,
    "idle": idle,
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RansomGuard benign workload suite")
    ap.add_argument("--workload", required=True, choices=sorted(WORKLOADS))
    ap.add_argument("--target", required=True, help="the corpus folder (for jobs that read or edit user files)")
    ap.add_argument("--work", required=True, help="where new files go (inside /data so the sensor sees them)")
    ap.add_argument("--run", required=True)
    ap.add_argument("--gt")
    args = ap.parse_args(argv)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    gt = GroundTruth(args.gt, args.run, "benign", args.workload)
    gt.send("benign_start", workload=args.workload)
    res = WORKLOADS[args.workload](Path(args.target), work, gt)
    gt.send("end", **{k: v for k, v in res.items() if isinstance(v, (int, str))})
    gt.close()
    return 0 if not res.get("rc") else 1


if __name__ == "__main__":
    sys.exit(main())
