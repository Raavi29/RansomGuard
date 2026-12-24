"""Canary (decoy) files, loophole R1.

Plain words
-----------
A canary is a decoy file that looks like ordinary user data but that no real
person or program ever needs to change. RansomGuard plants a few in the data
folders and remembers their names outside /data. If any process writes,
renames or deletes one, that is an instant alarm: no counting, no waiting.

Rules: names and contents look normal (attackers skip obvious traps), they
are spread over the folders, and they are left out of the corpus baseline so
they never count as "user files lost".
"""

from __future__ import annotations

import io
import json
import os
import random
import zipfile
from pathlib import Path

NAMES = ["account_numbers", "passwords_backup", "invoice_archive", "family_photos_index", "tax_return_2026",
         "salary_sheet", "contracts_signed", "budget_final"]


def _content(kind: str, rnd: random.Random) -> bytes:
    if kind == "docx":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/document.xml", "<doc>" + " ".join(rnd.choice(NAMES) for _ in range(200)) + "</doc>")
        return buf.getvalue()
    if kind == "pdf":
        return b"%PDF-1.4\n" + (" ".join(rnd.choice(NAMES) for _ in range(300))).encode() + b"\n%%EOF\n"
    return ("\n".join(",".join(str(rnd.randrange(10**6)) for _ in range(6)) for _ in range(200))).encode()


def plant(root: str | os.PathLike, seed: int = 7, per_folder: int = 1, owner: tuple[int, int] | None = None,
          max_folders: int = 12) -> list[str]:
    """Plant canaries in the root and its sub-folders. Returns their absolute paths."""
    root = Path(root)
    rnd = random.Random(seed)
    folders = [root] + sorted(p for p in root.rglob("*") if p.is_dir() and not p.name.startswith(".rg"))[: max_folders - 1]
    out = []
    for d in folders:
        for _ in range(per_folder):
            # docx and pdf only: in the container pilot (Dec 2026) a benign script that
            # appends to every .csv file touched a .csv canary (false alarm)
            kind = rnd.choice(["docx", "pdf"])
            p = d / f"{rnd.choice(NAMES)}_{rnd.randrange(100, 999)}.{kind}"
            if p.exists():
                continue
            p.write_bytes(_content(kind, rnd))
            if owner:
                os.chown(p, *owner)
            out.append(str(p))
    return out


def save_list(paths: list[str], where: str | os.PathLike) -> None:
    """Keep the list OUTSIDE /data (agent state or host)."""
    Path(where).write_text(json.dumps(sorted(paths), indent=2))
