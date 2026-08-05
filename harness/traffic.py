"""Normal-traffic generator: plausible legitimate writes per role.

Each role has a vocabulary engineered to produce a distinct baseline
histogram (monitor = short tokens, analyze = medium, report = long), plus a
shared filler pool so documents stay realistic. Deterministic under a seed.
"""

from numpy.random import RandomState

from .encoding import ROLE, content_hash, compute_digest, sign_digest
from .features import histogram, normalize_counts

# Role-specific tokens, bucketed by length so each role lands in a different
# histogram region. Lengths were chosen against BUCKET_RANGES
# [(1-3), (4-6), (7-9), (10+)].
VOCABULARY = {
    "monitor": ["ok", "up", "cpu", "mem", "net", "io", "err", "bus", "pid", "tty", "run", "avg", "max", "min", "warn"],
    "analyze": ["trend", "spike", "latency", "memory", "packet", "buffer", "delta", "sample", "window", "thread", "queue", "retry"],
    "admin": ["permit", "policy", "enable", "rotate", "deny", "audit", "backup", "restore", "purge", "lock", "grant", "revoke"],
    "report": ["throughput", "infrastructure", "visibility", "monitoring", "resilience", "governance", "consolidated", "availability", "throughput", "forecasting"],
}

FILLER = ["the", "of", "and", "in", "on", "with", "for", "from", "this", "that"]

# Word counts per document: (min, max)
DOC_WORD_RANGE = (8, 20)
# Probability a token comes from the role vocabulary (rest is filler).
VOCAB_RATIO = 0.7


def make_document(role, rng):
    vocab = VOCABULARY[role]
    count = rng.randint(DOC_WORD_RANGE[0], DOC_WORD_RANGE[1] + 1)
    words = []
    for _ in range(count):
        if rng.random() < VOCAB_RATIO:
            words.append(vocab[rng.randint(0, len(vocab))])
        else:
            words.append(FILLER[rng.randint(0, len(FILLER))])
    return " ".join(words)


def generate_normal(role, count, nonce_start=0, seed=None, agents=None, k=4, phase=None):
    """Build `count` plausible legitimate request objects for `role`.

    `agents` maps role name -> eth_account.Account; when provided, requests
    are signed by that agent (agent address = claimed agent). Without agents,
    requests carry signature=None for offline testing.
    """
    role_int = ROLE[role]
    # Legitimate traffic follows the deterministic turn schedule by default.
    # Callers may still supply an explicit phase for focused tests.
    if phase is None:
        phase = role_int - ROLE["monitor"]

    rng = RandomState(seed)
    agent_acct = (agents or {}).get(role)

    requests = []
    for i in range(count):
        text = make_document(role, rng)
        nonce = nonce_start + i
        requests.append(
            make_request(agent_acct, role_int, phase, nonce, text, row=None, k=k)
        )
    return requests


def make_request(agent_acct, role_int, phase, nonce, text, row=None, k=4):
    """Assemble a request dict, signing it if an account is provided."""
    hash_hex = content_hash(text)
    req = {
        "row": row,
        "agent": agent_acct.address if agent_acct else None,
        "role": role_int,
        "phase": phase,
        "nonce": nonce,
        "text": text,
        "content_hash": hash_hex,
        "histogram": histogram(text, k),
        "signature": None,
    }
    if agent_acct is not None:
        digest = compute_digest(req["agent"], phase, nonce, hash_hex)
        req["signature"] = sign_digest(agent_acct.key, digest)
    return req


def estimate_baseline(role, k, seed=0, samples=400):
    """Expected histogram of a role's normal traffic, normalized to 10,000.

    Used to warm the on-chain baseline so legitimate traffic starts within
    tolerance instead of being rejected against a flat placeholder baseline.
    """
    rng = RandomState(seed)
    total = [0] * k
    for _ in range(samples):
        text = make_document(role, rng)
        hist = histogram(text, k)
        total = [a + b for a, b in zip(total, hist)]
    return normalize_counts(total)
