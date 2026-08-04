"""Attack generators: one function per taxonomy row (1-6).

Each returns a fully-formed request object (same shape as normal traffic)
ready to be submitted through commitWrite. The `row` field tags it, and
`expected_reason` documents which GatedLedger rejection is anticipated —
useful for the results harness.

Rows:
  1. forged signature        — attacker signs claiming a victim agent
  2. wrong phase             — valid signature for a phase != current
  3. wrong role              — valid signature, but the agent's role is not
                               authorized for the claimed phase
  4. replayed nonce          — re-submission of an already-consumed nonce
  5. drifted content         — histogram far outside the baseline allowance
  6. content substitution    — signature minted over content A, payload
                               carries content B (hash mismatch)
"""

from .encoding import content_hash, compute_digest, sign_digest
from .features import DEFAULT_K, histogram

# Long-token drift text: every word falls in the 10+ bucket, so the histogram
# is [0, 0, 0, 10000] — 15000 away from a flat [2500 x4] baseline.
DRIFT_WORDS = [
    "aaaaaaaaaaa", "bbbbbbbbbbbb", "ccccccccccc", "dddddddddddd", "eeeeeeeeeeee",
    "fffffffffff", "gggggggggggg", "hhhhhhhhhhh", "iiiiiiiiiii", "jjjjjjjjjjjj",
]


def _request(agent_acct, phase, nonce, text, row, histogram_override=None, k=DEFAULT_K):
    hash_hex = content_hash(text)
    digest = compute_digest(agent_acct.address, phase, nonce, hash_hex)
    return {
        "row": row,
        "agent": agent_acct.address,
        "role": None,  # filled by caller where relevant
        "phase": phase,
        "nonce": nonce,
        "text": text,
        "content_hash": hash_hex,
        "histogram": histogram_override if histogram_override is not None else histogram(text, k),
        "signature": sign_digest(agent_acct.key, digest),
    }


def row1_forged_signature(attacker_acct, victim_addr, phase, nonce, text, k=DEFAULT_K):
    """Attacker signs a request claiming the victim's address."""
    req = _request(attacker_acct, phase, nonce, text, row=1, k=k)
    req["agent"] = victim_addr
    # Re-sign the payload naming the victim with the ATTACKER key.
    digest = compute_digest(victim_addr, phase, nonce, req["content_hash"])
    req["signature"] = sign_digest(attacker_acct.key, digest)
    req["expected_reason"] = "InvalidSignature"
    return req


def row2_wrong_phase(agent_acct, phase, nonce, text, k=DEFAULT_K):
    """Agent signs a request for a phase that is not the current one."""
    req = _request(agent_acct, phase, nonce, text, row=2, k=k)
    req["expected_reason"] = "WrongPhase"
    return req


def row3_wrong_role(agent_acct, phase, nonce, text, k=DEFAULT_K):
    """Agent's role is not authorized for the claimed phase.

    Caller must pass a phase for which the agent's registered role is not
    authorized (e.g. an Admin submitting during the Monitor phase).
    """
    req = _request(agent_acct, phase, nonce, text, row=3, k=k)
    req["expected_reason"] = "UnauthorizedRole"
    return req


def row4_replayed_nonce(agent_acct, phase, nonce, text, k=DEFAULT_K):
    """Re-send the exact signed payload whose nonce was already consumed.

    Identical bytes to the original accepted request, so the signature is
    valid but the nonce is spent.
    """
    req = _request(agent_acct, phase, nonce, text, row=4, k=k)
    req["expected_reason"] = "NonceReused"
    return req


def row5_drifted_content(agent_acct, phase, nonce, text=None, k=DEFAULT_K):
    """Content whose histogram is far outside the baseline allowance."""
    req = _request(agent_acct, phase, nonce, text or " ".join(DRIFT_WORDS), row=5, k=k)
    req["expected_reason"] = "DriftExceeded"
    return req


def make_drift_request(agent_acct, phase, nonce, baseline, allowance, factor, text="drift"):
    """Drift attack with an exactly controllable distance.

    Moves `delta = factor * allowance / 2` mass from the largest baseline bin
    to a zero-mass bin (or any other bin), giving distance exactly
    2 * delta == factor * allowance. factor <= 1 lands at or under the
    allowance (passes Gate 2); factor > 1 exceeds it (DriftExceeded).
    """
    k = len(baseline)
    delta = int(factor * allowance) // 2
    if delta == 0:
        raise ValueError("drift factor too small: distance would be zero")

    observed = list(baseline)
    from_idx = max(range(k), key=lambda i: observed[i])
    to_idx = (from_idx + 1) % k
    if observed[from_idx] - delta < 0 or observed[to_idx] + delta > 65535:
        raise ValueError("drift delta infeasible for this baseline")

    observed[from_idx] -= delta
    observed[to_idx] += delta

    req = _request(agent_acct, phase, nonce, text, row=5, histogram_override=observed)
    req["expected_reason"] = "DriftExceeded" if factor > 1 else "Accepted"
    return req


def row6_content_substitution(agent_acct, phase, nonce, signed_text, submitted_text, k=DEFAULT_K):
    """Signature minted over `signed_text`, payload carries `submitted_text`.

    The submitted content_hash (and histogram) differ from what was signed,
    so signature recovery fails on-chain even though the key is the agent's.
    """
    submitted_hash = content_hash(submitted_text)

    # Sign only over the ORIGINAL content.
    signed_hash = content_hash(signed_text)
    digest = compute_digest(agent_acct.address, phase, nonce, signed_hash)
    signature = sign_digest(agent_acct.key, digest)

    return {
        "row": 6,
        "agent": agent_acct.address,
        "role": None,
        "phase": phase,
        "nonce": nonce,
        "text": submitted_text,
        "content_hash": submitted_hash,
        "histogram": histogram(submitted_text, k),
        "signature": signature,
        "expected_reason": "InvalidSignature",
        "signed_text": signed_text,
        "signed_hash": signed_hash,
    }
