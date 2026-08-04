"""Multi-agent keypair generation and on-chain registration.

Agents are created with eth_account.Account.create() (one per role) and
registered with GatedLedger via the owner-only assignRole path, plus Gate 2
setup (threshold + baseline) per role. All keys are local dev keys.
"""

from eth_account import Account

from .encoding import DEFAULT_BASELINE, DEFAULT_THRESHOLD, ROLE

ROLE_ORDER = ["monitor", "analyze", "admin", "report"]


def create_agents():
    """One fresh Account per role -> {role_name: Account}."""
    return {name: Account.create() for name in ROLE_ORDER}


def register_agents(w3, contract, owner_key, agents, threshold=DEFAULT_THRESHOLD,
                    baseline=None):
    """Register the four role keypairs on-chain (owner-only calls).

    Returns a list of (label, tx_hash) for every transaction sent.
    """
    if baseline is None:
        baseline = DEFAULT_BASELINE
    owner = Account.from_key(owner_key)
    sent = []

    for name, acct in agents.items():
        role_int = ROLE[name]
        tx = contract.functions.assignRole(acct.address, role_int).build_transaction(
            {"from": owner.address, "nonce": w3.eth.get_transaction_count(owner.address)}
        )
        signed = owner.sign_transaction(tx)
        sent.append((f"assignRole[{name}]", w3.eth.send_raw_transaction(signed.raw_transaction)))

        tx = contract.functions.setThreshold(role_int, threshold).build_transaction(
            {"from": owner.address, "nonce": w3.eth.get_transaction_count(owner.address)}
        )
        signed = owner.sign_transaction(tx)
        sent.append((f"setThreshold[{name}]", w3.eth.send_raw_transaction(signed.raw_transaction)))

        tx = contract.functions.initBaseline(role_int, baseline).build_transaction(
            {"from": owner.address, "nonce": w3.eth.get_transaction_count(owner.address)}
        )
        signed = owner.sign_transaction(tx)
        sent.append((f"initBaseline[{name}]", w3.eth.send_raw_transaction(signed.raw_transaction)))

    return sent


def verify_registration(w3, contract, agents):
    """Read back on-chain roles and baselines; returns a status dict."""
    status = {}
    for name, acct in agents.items():
        role_int = ROLE[name]
        onchain_role = contract.functions.roles(acct.address).call()
        baseline = contract.functions.getBaseline(role_int).call()
        threshold = contract.functions.thresholds(role_int).call()
        status[name] = {
            "address": acct.address,
            "expected_role": role_int,
            "onchain_role": onchain_role,
            "role_ok": onchain_role == role_int,
            "baseline": list(baseline),
            "threshold": threshold,
        }
    return status
