"""Host keys (loopholes K1, K2).

* The host's Ed25519 signing key lives only on the host. It signs receipts.
* Each run gets a fresh 32-byte MAC key (``key0``) and a nonce. The host keeps
  key0 in its key store (a folder only the host user can read) and hands it to
  the VM agent through a pipe at run start. The VM never writes it to disk.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


@dataclass
class RunCredentials:
    run_id: str
    key0: bytes
    nonce: str

    @property
    def fingerprint(self) -> str:
        """Safe to log: a hash of the key, not the key."""
        return hashlib.sha256(b"rg-key-fpr|" + self.key0).hexdigest()[:16]

    def to_pipe(self) -> bytes:
        """One line handed to the agent on stdin."""
        return f"{self.run_id} {base64.b64encode(self.key0).decode()} {self.nonce}\n".encode()

    @classmethod
    def from_pipe(cls, line: bytes | str) -> "RunCredentials":
        if isinstance(line, bytes):
            line = line.decode()
        run_id, key_b64, nonce = line.strip().split()
        return cls(run_id, base64.b64decode(key_b64), nonce)


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


class HostKeys:
    def __init__(self, keydir: str | os.PathLike):
        self.keydir = Path(keydir)
        self.keydir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.keydir, 0o700)
        priv_path = self.keydir / "host_ed25519.pem"
        if not priv_path.exists():
            key = Ed25519PrivateKey.generate()
            _write_private(
                priv_path,
                key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            )
            (self.keydir / "host_ed25519.pub").write_bytes(
                key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            )
        self._priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        self.public_raw = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def public_b64(self) -> str:
        return base64.b64encode(self.public_raw).decode()

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.public_raw).hexdigest()[:16]

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self._priv.sign(data)).decode()

    # ---- run keys ---------------------------------------------------------
    def new_run(self, run_id: str | None = None) -> RunCredentials:
        run_id = run_id or ("run-" + uuid.uuid4().hex[:12])
        creds = RunCredentials(run_id, secrets.token_bytes(32), secrets.token_hex(16))
        _write_private(self.keydir / "runs" / f"{run_id}.key", creds.key0)
        (self.keydir / "runs" / f"{run_id}.nonce").write_text(creds.nonce)
        return creds

    def run_key(self, run_id: str) -> bytes:
        return (self.keydir / "runs" / f"{run_id}.key").read_bytes()

    def run_nonce(self, run_id: str) -> str:
        return (self.keydir / "runs" / f"{run_id}.nonce").read_text().strip()


def verify_signature(public_raw: bytes, data: bytes, sig_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(base64.b64decode(sig_b64), data)
        return True
    except Exception:
        return False
