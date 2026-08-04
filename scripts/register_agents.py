"""Register four role keypairs with the deployed GatedLedger.

Creates one Account per role (Monitor/Analyze/Admin/Report) with
eth_account.Account.create(), registers each via the owner-only assignRole
call, and configures Gate 2 (threshold + baseline) per role. Also stores the
agent keypairs to harness/agents_local.json for later phases (dev only).

Usage:
    venv/Scripts/python.exe scripts/register_agents.py [contract_address]
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from eth_account import Account
from web3 import Web3

from harness.agents import create_agents, register_agents, verify_registration

RPC_URL = "http://127.0.0.1:8545"
OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ARTIFACT_PATH = os.path.join(ROOT, "artifacts", "contracts", "GatedLedger.sol", "GatedLedger.json")
OUT_PATH = os.path.join(ROOT, "harness", "agents_local.json")


def load_contract(w3, address):
    with open(ARTIFACT_PATH) as f:
        artifact = json.load(f)
    return w3.eth.contract(address=address, abi=artifact["abi"])


def main():
    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    if not w3.is_connected():
        sys.exit("ERROR: local node not running (npx hardhat node)")

    address = sys.argv[1] if len(sys.argv) > 1 else None
    if address is None:
        sys.exit("ERROR: pass the deployed GatedLedger address as an argument")

    contract = load_contract(w3, address)
    print(f"Contract: {address}")

    agents = create_agents()
    owner = Account.from_key(OWNER_KEY)
    print(f"Owner: {owner.address}")

    sent = register_agents(w3, contract, OWNER_KEY, agents)
    print(f"Sent {len(sent)} setup transactions:")
    for label, tx_hash in sent:
        w3.eth.wait_for_transaction_receipt(tx_hash)
        print(f"  {label}: {tx_hash.hex()}")

    status = verify_registration(w3, contract, agents)
    print("\nRegistration status:")
    ok = True
    for name, info in status.items():
        print(f"  {name}: addr={info['address']} role_onchain={info['onchain_role']} "
              f"role_ok={info['role_ok']} baseline={info['baseline']} threshold={info['threshold']}")
        ok = ok and info["role_ok"]

    with open(OUT_PATH, "w") as f:
        json.dump(
            {
                "contract_address": address,
                "agents": {
                    name: {"address": acct.address, "private_key": acct.key.hex()}
                    for name, acct in agents.items()
                },
            },
            f,
            indent=2,
        )
    print(f"\nAgent keypairs saved to {OUT_PATH} (dev only)")

    if ok:
        print("ALL AGENTS REGISTERED OK")
    else:
        sys.exit("REGISTRATION MISMATCH")


if __name__ == "__main__":
    main()
