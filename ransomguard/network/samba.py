"""A private Samba file server for tests and the container pilot.

Plain words
-----------
In the lab, the file server is its own VM. On one machine we start ``smbd``
with a private config: it listens only on loopback, on its own port, with
its own state folders and a password database that only holds the lab's
test account. The password is random per run and handed to the remote
emulator through environment variables.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

CONF = """[global]
  server role = standalone server
  smb ports = {port}
  bind interfaces only = yes
  interfaces = lo
  pid directory = {state}
  lock directory = {state}
  state directory = {state}
  cache directory = {state}
  ncalrpc dir = {state}/ncalrpc
  private dir = {priv}
  log file = {state}/log.%m
  disable netbios = yes
  server min protocol = SMB2_10
  server smb encrypt = {encrypt}
  passdb backend = tdbsam:{priv}/passdb.tdb
[{share}]
  path = {path}
  read only = no
  valid users = {user}
"""


def available() -> bool:
    return shutil.which("smbd") is not None and shutil.which("smbpasswd") is not None


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Samba:
    def __init__(self, workdir: str | os.PathLike, share_path: str, user: str, share: str = "lab", port: int | None = None,
                 encrypt: str = "off"):
        self.dir = Path(workdir)
        self.state = self.dir / "state"
        self.priv = self.dir / "priv"
        for d in (self.state, self.priv):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.priv, 0o700)
        self.port = port or free_port()
        self.share, self.user = share, user
        self.password = "lab-" + secrets.token_urlsafe(12)
        self.conf = self.dir / "smb.conf"
        self.conf.write_text(CONF.format(port=self.port, state=self.state, priv=self.priv, encrypt=encrypt,
                                         share=share, path=share_path, user=user))
        self.proc: subprocess.Popen | None = None

    def start(self) -> "Samba":
        subprocess.run(["smbpasswd", "-c", str(self.conf), "-s", "-a", self.user],
                       input=f"{self.password}\n{self.password}\n", text=True, check=True, capture_output=True)
        # Own session: when smbd stops it signals its whole process group, which must not be ours.
        # stdin stays an open pipe: in --foreground mode smbd exits when its stdin reaches end of file.
        self.proc = subprocess.Popen(["smbd", "--foreground", "--no-process-group", f"--configfile={self.conf}",
                                      "--debug-stdout"], stdin=subprocess.PIPE, stdout=open(self.dir / "smbd.out", "wb"),
                                     stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return self
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("smbd did not start: " + (self.dir / "smbd.out").read_text()[-500:])

    def env(self) -> dict:
        return {"RG_SMB_USER": self.user, "RG_SMB_PASS": self.password}

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        subprocess.run(["pkill", "-f", "--", f"--configfile={self.conf}"], capture_output=True)
