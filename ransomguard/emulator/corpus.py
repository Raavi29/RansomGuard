"""Corpus generator and baseline manifest (milestone M2).

Plain words
-----------
The "corpus" is the pretend user data the emulator attacks: documents,
spreadsheets, pictures, a small database, plain text. It is made from a fixed
seed, so every run starts from exactly the same files. Right after making it
we record a *baseline manifest*: the SHA-256 hash and type of every file. At
the end of a run, a restored file is only "recovered" if its hash matches the
baseline again.

Real formats are used where it is cheap (real ZIP-based .docx/.xlsx, real PNG,
real SQLite), so the "format broken" detector has something true to check.
"""

from __future__ import annotations

import io
import json
import os
import random
import sqlite3
import struct
import zipfile
import zlib
from pathlib import Path

from ransomguard.common.hashing import sha256_file
from ransomguard.detect.magic import detect_type

WORDS = (
    "report budget meeting project invoice draft summary client quarter plan review "
    "notes schedule results design order payment contract policy team update data"
).split()

FOLDERS = ["Documents", "Documents/Finance", "Documents/Projects", "Pictures", "Work", "Work/Reports", "Notes"]
MARKER_NAME = ".ransomguard-lab-target"
MARKER_TEXT = "RANSOMGUARD LAB TARGET - synthetic data only - safe to encrypt in the lab\n"


def _text(rnd: random.Random, n_words: int) -> str:
    lines = []
    for _ in range(max(1, n_words // 12)):
        lines.append(" ".join(rnd.choice(WORDS) for _ in range(12)).capitalize() + ".")
    return "\n".join(lines) + "\n"


def _png(rnd: random.Random, w: int, h: int) -> bytes:
    raw = b"".join(b"\x00" + bytes(rnd.randrange(256) for _ in range(w * 3)) for _ in range(h))

    def chunk(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 6))
        + chunk(b"IEND", b"")
    )


def _office(rnd: random.Random, kind: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        body = "".join(f"<p>{_text(rnd, 30)}</p>" for _ in range(rnd.randrange(5, 40)))
        z.writestr("word/document.xml" if kind == "docx" else "xl/worksheets/sheet1.xml", f"<doc>{body}</doc>")
    return buf.getvalue()


def _pdf(rnd: random.Random) -> bytes:
    body = _text(rnd, rnd.randrange(200, 3000)).encode()
    return b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nstream\n" + body + b"\nendstream\n%%EOF\n"


def _csv(rnd: random.Random) -> bytes:
    rows = ["date,item,amount"] + [
        f"2026-{rnd.randrange(1, 13):02d}-{rnd.randrange(1, 29):02d},{rnd.choice(WORDS)},{rnd.randrange(1, 99999) / 100}"
        for _ in range(rnd.randrange(20, 800))
    ]
    return ("\n".join(rows) + "\n").encode()


def _sqlite(path: Path, rnd: random.Random) -> None:
    con = sqlite3.connect(path)
    con.execute("create table t (id integer primary key, name text, amount real)")
    con.executemany("insert into t(name, amount) values (?, ?)", [(rnd.choice(WORDS), rnd.random() * 1000) for _ in range(500)])
    con.commit()
    con.close()


def generate(root: str | os.PathLike, seed: int = 11, n_files: int = 120, owner: tuple[int, int] | None = None) -> dict:
    """Create the corpus under ``root`` and return the baseline manifest."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / MARKER_NAME).write_text(MARKER_TEXT)
    rnd = random.Random(seed)
    for d in FOLDERS:
        (root / d).mkdir(parents=True, exist_ok=True)
    kinds = ["txt", "md", "csv", "pdf", "docx", "xlsx", "png", "db", "json"]
    weights = [20, 10, 12, 12, 14, 10, 12, 3, 7]
    for i in range(n_files):
        kind = rnd.choices(kinds, weights)[0]
        folder = rnd.choice(FOLDERS)
        name = f"{rnd.choice(WORDS)}_{i:04d}.{kind}"
        path = root / folder / name
        if kind in ("txt", "md"):
            path.write_text(_text(rnd, rnd.randrange(50, 4000)))
        elif kind == "csv":
            path.write_bytes(_csv(rnd))
        elif kind == "pdf":
            path.write_bytes(_pdf(rnd))
        elif kind in ("docx", "xlsx"):
            path.write_bytes(_office(rnd, kind))
        elif kind == "png":
            path.write_bytes(_png(rnd, rnd.randrange(8, 64), rnd.randrange(8, 64)))
        elif kind == "db":
            _sqlite(path, rnd)
        elif kind == "json":
            path.write_text(json.dumps({"items": [{"k": rnd.choice(WORDS), "v": rnd.random()} for _ in range(rnd.randrange(5, 200))]}))
    if owner is not None:
        for dirpath, dirnames, filenames in os.walk(root):
            os.chown(dirpath, *owner)
            for n in filenames:
                os.chown(os.path.join(dirpath, n), *owner)
    return baseline_manifest(root, seed)


def baseline_manifest(root: str | os.PathLike, seed: int | None = None) -> dict:
    root = Path(root)
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = [d for d in dirnames if not (rel_dir == Path(".") and d.startswith(".rg"))]
        for n in sorted(filenames):
            if n == MARKER_NAME or n.startswith(".rg-canary"):
                continue
            full = Path(dirpath) / n
            if full.is_symlink() or not full.is_file():
                continue
            with open(full, "rb") as f:
                head = f.read(4096)
            files[str(full.relative_to(root))] = {
                "sha256": sha256_file(full),
                "size": full.stat().st_size,
                "type": detect_type(head, full.suffix),
            }
    return {"root": str(root), "seed": seed, "files": files}
