"""RansomGuard v1.

A Linux defence that, when it sees ransomware-like encryption, freezes the
suspect, collects evidence, seals it on a separate host, and only then
contains, restores and verifies. Every step is written to one hash chain.

The v0 prototype lives in ``src/`` and is kept as the "before" baseline.
This package is the v1 system described in the master implementation plan.

Only synthetic, ransomware-like behaviour from our own emulator is ever used.
"""

__version__ = "1.0.0.dev0"

# Version of the sealed package layout. Change it only with a new number.
PACKAGE_LAYOUT_VERSION = 1
