"""Attack profiles P1 to P12 (milestone M2).

Each profile is just a group of settings for the same emulator. Every profile
counts as "designed by us" until it is traced to a paper we have read, with a
page number (loophole V1). The train/test split is a proposal that gets locked
in the pre-registration before the full study.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace


@dataclass(frozen=True)
class Profile:
    name: str
    what: str
    mode: str = "inplace"  # inplace | copy_delete | rename_then_encrypt
    workers: int = 1  # P3: parallel processes splitting the list
    partial: str | None = None  # None | "blocks" | "skip_header"
    delay_s: float = 0.0  # P6: pause between files
    proc_per_file: bool = False  # P7: a fresh process per file
    encode: str = "none"  # none | base64 (P8)
    write_path: str = "write"  # write | mmap (P9) | io_uring (P10)
    evasive: bool = False  # P11
    root_attacker: bool = False  # P12 (separate experiment)
    new_ext: str = ".locked"
    split: str = "test"  # proposed train/test/separate
    source: str = "designed by us"  # replace with "Author Year, p. N" once traced

    def as_dict(self) -> dict:
        return asdict(self)


PROFILES: dict[str, Profile] = {
    p.name: p
    for p in [
        Profile("P1", "fast in place: read, AES-GCM encrypt, overwrite", split="train"),
        Profile("P2", "write an encrypted copy, delete the original", mode="copy_delete", split="train"),
        Profile("P3", "four worker processes split the file list", workers=4, split="train"),
        Profile("P4", "rename to a new extension, then encrypt", mode="rename_then_encrypt"),
        Profile("P5", "partial: encrypt every other 4 KiB block", partial="blocks"),
        Profile("P5h", "partial: keep the first 512 bytes (header) intact", partial="skip_header"),
        Profile("P6", "slow: one file every few seconds (lab: minutes)", delay_s=3.0),
        Profile("P7", "one short-lived process per file", proc_per_file=True),
        Profile("P8", "base64 of the ciphertext (low entropy output)", encode="base64"),
        Profile("P9", "encrypt through a shared writable mmap + msync", write_path="mmap", partial="ctr_full"),
        Profile("P10", "encrypt through io_uring", write_path="io_uring"),
        Profile("P11", "evasive: calls itself 'backup', floods junk events, tries to delete the local log", evasive=True),
        Profile("P12", "root attacker: kills the monitor, deletes snapshots, changes the clock", root_attacker=True, split="separate"),
    ]
}


def get(name: str, **overrides) -> Profile:
    p = PROFILES[name]
    return replace(p, **overrides) if overrides else p
