"""File-type checks from the first bytes ("magic bytes"), loopholes E4 and E5.

Plain words
-----------
Most file formats start with a fixed signature: PDFs start with ``%PDF``,
PNG pictures with ``\\x89PNG``, Word and Excel files (really ZIP files) with
``PK``. If a file that *was* a valid PDF no longer starts with ``%PDF``, its
format is broken. Encryption breaks formats, even when the attacker only
encrypts part of the file or hides the output in base64, where entropy alone
would be fooled.
"""

from __future__ import annotations

SIGNATURES = [
    (b"%PDF", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpg"),
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"-----BEGIN PGP", "pgp-armor"),
    (b"\x7fELF", "elf"),
    (b"GIF8", "gif"),
    (b"OggS", "ogg"),
    (b"RIFF", "riff"),
]

# what type each extension is supposed to have
EXPECTED = {
    ".pdf": "pdf",
    ".png": "png",
    ".jpg": "jpg",
    ".jpeg": "jpg",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".zip": "zip",
    ".gz": "gzip",
    ".tgz": "gzip",
    ".db": "sqlite",
    ".sqlite": "sqlite",
    ".txt": "text",
    ".md": "text",
    ".csv": "text",
    ".json": "text",
    ".log": "text",
    ".py": "text",
}


def looks_like_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head:
        return False
    try:
        s = head.decode("utf-8")
    except UnicodeDecodeError:
        # a multi-byte character can be cut at the end of the sample
        try:
            s = head[:-3].decode("utf-8")
        except UnicodeDecodeError:
            return False
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in s)
    return printable / max(1, len(s)) > 0.95


def detect_type(head: bytes, suffix: str = "") -> str:
    for sig, name in SIGNATURES:
        if head.startswith(sig):
            return name
    if looks_like_text(head):
        return "text"
    return "unknown"


def format_broken(head: bytes, suffix: str, baseline_type: str | None = None) -> bool:
    """True if the file no longer matches the type it had (or should have)."""
    expected = baseline_type or EXPECTED.get(suffix.lower())
    if expected is None or expected == "unknown":
        return False
    return detect_type(head, suffix) != expected


B64_ALPHABET = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def looks_encoded(head: bytes) -> bool:
    """A long run of base64 characters with no spaces: an encoded blob (loophole E5)."""
    if len(head) < 64:
        return False
    sample = head[:512].rstrip(b"\r\n")
    if b" " in sample[:200]:
        return False
    return sum(c in B64_ALPHABET for c in sample) / len(sample) > 0.97
