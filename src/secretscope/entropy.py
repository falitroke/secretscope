"""Shannon entropy helpers used to filter out false positives.

Random-looking keys carry noticeably more entropy than ordinary words or
placeholder values such as ``changeme`` or ``your_api_here``. Comparing the
entropy of a candidate match against a per-rule threshold lets us keep the
recall of pattern matching while dropping the noisiest false positives.
"""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy (in bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_probably_secret(value: str, threshold: float = 3.5, min_length: int = 8) -> bool:
    """Heuristic check: long enough *and* high entropy."""
    if len(value) < min_length:
        return False
    return shannon_entropy(value) >= threshold