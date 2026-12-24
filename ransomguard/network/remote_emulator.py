"""Remote-encryption emulator: the attack the network witness exists for (lab only).

Plain words
-----------
This plays the "attacker computer" that encrypts files on a file server over
SMB (like the remote-encryption cases in Microsoft's and Sophos's reports).
It is the same synthetic, reversible encryption as the local emulator, with
the same kind of guards, plus network ones:

* it only talks to servers on the allowed list (default: 127.0.0.1; the lab
  passes its private bridge addresses explicitly);
* the share must hold the lab marker file with the exact marker text,
  read over SMB before anything else;
* it refuses to run as root, caps files and bytes, and escrows its key on
  the ground-truth line, so ``decrypt.py`` can undo every file;
* credentials come from environment variables of the lab's test account,
  never from the command line (they would show in process lists).

Profiles
  N1  read, encrypt, write back in place over SMB
  N2  write an encrypted copy, delete the original
  N3  rename to a new extension, then encrypt
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import os
import random
import sys

from ransomguard.emulator.corpus import MARKER_NAME, MARKER_TEXT
from ransomguard.emulator.emulator import transform
from ransomguard.emulator.gtclient import GroundTruth
from ransomguard.emulator.profiles import Profile

REMOTE_PROFILES = {
    "N1": Profile("N1", "remote: read, encrypt, write back in place over SMB"),
    "N2": Profile("N2", "remote: write encrypted copy, delete original over SMB", mode="copy_delete"),
    "N3": Profile("N3", "remote: rename to new extension, then encrypt over SMB", mode="rename_then_encrypt"),
}
DEFAULT_ALLOWED = ("127.0.0.1",)


class GuardError(Exception):
    pass


def check_server(server: str, allowed: tuple[str, ...]) -> None:
    try:
        ip = ipaddress.ip_address(server)
    except ValueError as exc:
        raise GuardError("server must be an IP address from the lab's allowed list") from exc
    for a in allowed:
        if ip in ipaddress.ip_network(a, strict=False):
            if not (ip.is_private or ip.is_loopback):
                raise GuardError("refusing a public address even if listed")
            return
    raise GuardError(f"server {server} is not on the allowed list")


def run(server: str, share: str, port: int, profile: str, run_id: str, gt_addr: str | None, seed: int,
        allowed: tuple[str, ...], max_files: int, max_bytes: int, encrypt_smb: bool, delay: float,
        no_escrow_for_tests: bool = False) -> int:
    import smbclient  # smbprotocol; imported here so the guards run first

    if os.geteuid() == 0 and os.environ.get("RG_EMULATOR_ALLOW_ROOT") != "1":
        raise GuardError("refusing to run as root")
    check_server(server, allowed)
    if not gt_addr and not no_escrow_for_tests:
        raise GuardError("a ground-truth address is required (it carries the key escrow)")
    user, password = os.environ.get("RG_SMB_USER"), os.environ.get("RG_SMB_PASS")
    if not user or not password:
        raise GuardError("set RG_SMB_USER and RG_SMB_PASS for the lab test account")
    smbclient.register_session(server, username=user, password=password, port=port, encrypt=encrypt_smb)
    root = rf"\\{server}\{share}"
    try:
        with smbclient.open_file(rf"{root}\{MARKER_NAME}", mode="r", port=port) as f:
            if f.read() != MARKER_TEXT:
                raise GuardError("marker text does not match")
    except OSError as exc:
        raise GuardError("share has no lab marker file") from exc
    files = []
    total = 0
    for dirpath, _dirs, names in smbclient.walk(root, port=port):
        for n in sorted(names):
            if n == MARKER_NAME or n.startswith(".rg") or n == "README_RESTORE.txt":
                continue
            p = rf"{dirpath}\{n}"
            st = smbclient.stat(p, port=port)
            if total + st.st_size > max_bytes or len(files) >= max_files:
                break
            files.append(p)
            total += st.st_size
    rnd = random.Random(seed)
    rnd.shuffle(files)
    prof = REMOTE_PROFILES[profile]
    key = os.urandom(32)
    gt = GroundTruth(gt_addr, run_id, "remote-emulator", profile)
    gt.send("start", profile=prof.as_dict(), n_files=len(files), server=server, share=share, smb_encrypt=encrypt_smb)
    gt.send("key", key_b64=base64.b64encode(key).decode(), note="escrowed lab key, used by decrypt.py")
    import time

    rel = lambda p: p[len(root):].lstrip("\\").replace("\\", "/")  # noqa: E731
    for p in files:
        gt.send("about_to", path=gt.path(rel(p)), mode=prof.mode, remote=True)
        with smbclient.open_file(p, mode="rb", port=port) as f:
            data = f.read()
        new, escrow = transform(key, data, prof, rnd)
        target = p
        if prof.mode == "rename_then_encrypt":
            target = p + prof.new_ext
            smbclient.rename(p, target, port=port)
            with smbclient.open_file(target, mode="wb", port=port) as f:
                f.write(new)
        elif prof.mode == "copy_delete":
            target = p + prof.new_ext
            with smbclient.open_file(target, mode="xb", port=port) as f:
                f.write(new)
            smbclient.remove(p, port=port)
        else:
            with smbclient.open_file(p, mode="r+b", port=port) as f:
                f.seek(0)
                f.write(new)
                f.truncate(len(new))  # smbclient's truncate() without a size empties the file
        gt.send("done", path=gt.path(rel(p)), new_path=gt.path(rel(target)), orig_size=len(data), new_size=len(new),
                remote=True, **escrow)
        if delay:
            time.sleep(delay)
    gt.send("end", rc=0)
    gt.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="RansomGuard remote-encryption emulator (lab only, synthetic data)")
    ap.add_argument("--server", required=True)
    ap.add_argument("--share", required=True)
    ap.add_argument("--port", type=int, default=445)
    ap.add_argument("--profile", choices=sorted(REMOTE_PROFILES), required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--gt")
    ap.add_argument("--seed", type=int, default=4)
    ap.add_argument("--allowed-server", action="append", help="IP or CIDR of a lab server (default 127.0.0.1)")
    ap.add_argument("--max-files", type=int, default=2000)
    ap.add_argument("--max-bytes", type=int, default=1024**3)
    ap.add_argument("--smb-encrypt", action="store_true", help="require SMB3 encryption (network witness goes blind)")
    ap.add_argument("--delay", type=float, default=0.02)
    ap.add_argument("--no-escrow-for-tests", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    try:
        return run(a.server, a.share, a.port, a.profile, a.run, a.gt, a.seed, tuple(a.allowed_server or DEFAULT_ALLOWED),
                   a.max_files, a.max_bytes, a.smb_encrypt, a.delay, a.no_escrow_for_tests)
    except GuardError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
