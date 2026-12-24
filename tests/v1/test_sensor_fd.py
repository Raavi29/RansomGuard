"""The sensor must blame a write on the file that was open when it happened (no kernel needed)."""

import os

from ransomguard.sensor.ebpf import EbpfSensor


def _sensor(root):
    got = []
    return EbpfSensor(got.append, [str(root)], probe_content=False), got


def _writes(got):
    return [e.path for e in got if e.type == "write"]


def test_write_goes_to_the_named_open_when_the_fd_was_reused(tmp_path):
    """gpg closes its lock file and gets the same fd back for a document it only reads. By the time
    the write record is handled, /proc shows the document (24 Dec: false canary alarm)."""
    root = tmp_path.resolve()
    lock, doc = root / "lock", root / "doc.pdf"
    lock.write_text("x")
    doc.write_text("y")
    s, got = _sensor(root)
    fd = os.open(doc, os.O_RDONLY)  # what /proc shows now
    try:
        pid = os.getpid()
        s._handle(f"OA\t{pid}\t{pid}\t1\t-100\t{lock}")
        s._handle(f"OX\t{pid}\t{pid}\t2\t0\t{fd}\t{os.O_WRONLY | os.O_CREAT}")
        s._handle(f"W\t{pid}\t{pid}\t3\t{fd}\t11")
        assert _writes(got) == [str(lock)]
    finally:
        os.close(fd)
