"""Feature extraction: text -> k-bin basis-point histogram.

Pure Python, no web3/numpy dependencies, so it can be unit-tested in
isolation. Bins are word-length buckets; counts are normalized to integer
basis points that sum to exactly 10,000 (largest-remainder method, so no
silent rounding drift).
"""

import re

DEFAULT_K = 4
BUCKET_WIDTH = 3


def tokenize(text):
    """Lowercase alphanumeric word runs (deterministic for a given text)."""
    return re.findall(r"[a-z0-9]+", text.lower())


def bucket_counts(text, k=DEFAULT_K):
    """Raw word counts per length bucket.

    Bucket i covers word lengths [3*i+1, 3*i+3]; the last bucket is
    open-ended. For k=4: 1-3, 4-6, 7-9, 10+.
    """
    counts = [0] * k
    for token in tokenize(text):
        length = len(token)
        idx = min((length - 1) // BUCKET_WIDTH, k - 1)
        counts[idx] += 1
    return counts


def normalize_counts(counts):
    """Convert raw counts to basis points summing to exactly 10,000.

    Largest-remainder method: leftover basis points go to the bins with the
    biggest fractional parts (ties broken by count, deterministically).
    All-zero counts yield all-zero bins, which cannot sum to 10,000; callers
    must treat that as "no signal".
    """
    total = sum(counts)
    if total == 0:
        return [0] * len(counts)

    raw = [c * 10000 // total for c in counts]
    remainder = 10000 - sum(raw)

    ranked = sorted(
        range(len(counts)),
        key=lambda i: ((counts[i] * 10000) % total, counts[i]),
        reverse=True,
    )
    for i in range(remainder):
        raw[ranked[i]] += 1

    return raw


def histogram(text, k=DEFAULT_K):
    """Normalize a text's bucket counts to k basis points summing to 10,000.

    Empty text (no tokens) yields all-zero bins. Everything else sums exactly
    to 10,000.
    """
    return normalize_counts(bucket_counts(text, k))
