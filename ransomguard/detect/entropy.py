"""Shannon entropy of written bytes (milestone M4).

Plain words
-----------
Entropy measures how unpredictable bytes are, in bits per byte, from 0 to 8.
English text is around 4 to 5. Compressed or encrypted data is close to 8,
because good encryption looks like random noise. So "a process keeps writing
data with entropy near 8 over files that used to be text" is a strong sign.

Two traps (loopholes E4, E5, F1):
* compression also gives about 8, so entropy alone causes false alarms;
* base64-encoded ciphertext only reaches about 6, so entropy alone misses it.
That is why entropy is one signal among several, never the only one.

A small sample has a lower ceiling: 256 bytes can show at most 8 bits only if
every byte value appears exactly once. We therefore compare against the
entropy random data of the same length would have (``random_ceiling``).
"""

from __future__ import annotations

import math
from collections import Counter

BLOCK = 4096


def shannon(data: bytes) -> float:
    """Bits per byte, 0.0 for empty input."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def random_ceiling(n: int) -> float:
    """Approximate expected entropy of n uniformly random bytes.

    Uses the standard bias correction (Miller-Madow style) for small samples:
    H ~= 8 - (k - 1) / (2 n ln 2), with k = min(256, n) seen symbols.
    """
    if n <= 0:
        return 0.0
    k = min(256, n)
    return max(0.0, 8.0 - (k - 1) / (2 * n * math.log(2)))


def normalised(data: bytes) -> float:
    """Entropy divided by what random data of this length would show (0..~1)."""
    ceil = random_ceiling(len(data))
    return shannon(data) / ceil if ceil else 0.0


def sample_blocks(fh, size: int, blocks: int = 3, block: int = BLOCK) -> list[bytes]:
    """Read up to ``blocks`` samples (start, middle, end) from an open binary file."""
    out = []
    if size <= 0:
        return out
    offsets = [0]
    if size > block * 2 and blocks >= 2:
        offsets.append(size // 2)
    if size > block and blocks >= 3:
        offsets.append(max(0, size - block))
    for off in offsets:
        fh.seek(off)
        out.append(fh.read(block))
    return out


def high_entropy(samples: list[bytes], threshold: float = 0.97) -> bool:
    """True if every non-trivial sample looks random (normalised entropy >= threshold)."""
    vals = [normalised(s) for s in samples if len(s) >= 64]
    return bool(vals) and min(vals) >= threshold
