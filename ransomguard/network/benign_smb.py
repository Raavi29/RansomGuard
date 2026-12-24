"""Benign file-share jobs, so the network witness's false alarms are measured too.

* smb_upload  a backup job writes a few big new compressed files to the share
* smb_edit    a person edits documents on the share (appends a line, saves)
* smb_sync    a sync tool replaces many files with new versions of the same
              type (low-entropy content), via write-new-then-rename
"""

from __future__ import annotations

import argparse
import gzip
import io
import os
import sys
import time

from ransomguard.emulator.gtclient import GroundTruth


def main(argv=None) -> int:
    import smbclient

    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--share", required=True)
    ap.add_argument("--port", type=int, default=445)
    ap.add_argument("--job", choices=["smb_upload", "smb_edit", "smb_sync"], required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--gt")
    ap.add_argument("--smb-encrypt", action="store_true")
    a = ap.parse_args(argv)
    smbclient.register_session(a.server, username=os.environ["RG_SMB_USER"], password=os.environ["RG_SMB_PASS"],
                               port=a.port, encrypt=a.smb_encrypt)
    root = rf"\\{a.server}\{a.share}"
    gt = GroundTruth(a.gt, a.run, "benign-smb", a.job)
    gt.send("benign_start", workload=a.job)
    docs = []
    for dirpath, _d, names in smbclient.walk(root, port=a.port):
        docs += [rf"{dirpath}\{n}" for n in sorted(names) if n.endswith((".txt", ".md", ".csv"))]
    if a.job == "smb_upload":
        smbclient.makedirs(rf"{root}\Backups", exist_ok=True, port=a.port)
        for i in range(5):
            buf = io.BytesIO()
            with gzip.GzipFile(fileobj=buf, mode="wb") as g:
                g.write(os.urandom(200_000))
            p = rf"{root}\Backups\backup-{i}.tar.gz"
            gt.send("benign_new", path=p)
            with smbclient.open_file(p, mode="wb", port=a.port) as f:
                f.write(buf.getvalue())
    elif a.job == "smb_edit":
        for p in docs[:20]:
            gt.send("benign_edit", path=p, how="appended a line")
            with smbclient.open_file(p, mode="ab", port=a.port) as f:
                f.write(f"edited over SMB at {time.time():.0f}\n".encode())
            time.sleep(0.02)
    else:
        for p in docs[:20]:
            with smbclient.open_file(p, mode="rb", port=a.port) as f:
                data = f.read()
            tmp = p + ".sync-tmp"
            with smbclient.open_file(tmp, mode="wb", port=a.port) as f:
                f.write(data + b"\nsynced\n")
            gt.send("benign_edit", path=p, how="replaced by a new version")
            # Samba answers a replacing rename from this client with ACCESS_DENIED, so delete, then rename
            smbclient.remove(p, port=a.port)
            smbclient.rename(tmp, p, port=a.port)
    gt.send("end", rc=0)
    gt.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
