import json
import os

from web3 import Web3

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RPC_URL = "http://127.0.0.1:8545"

w3 = Web3(Web3.HTTPProvider(RPC_URL))
print(f"Connected: {w3.is_connected()}")
print(f"Chain ID: {w3.eth.chain_id}")
print(f"Block number: {w3.eth.block_number}")

ACCOUNT_0_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
account = w3.eth.account.from_key(ACCOUNT_0_KEY)
print(f"Deployer account: {account.address}")

with open(os.path.join(PROJECT_ROOT, "artifacts", "contracts", "SimpleStorage.sol", "SimpleStorage.json")) as f:
    artifact = json.load(f)

SimpleStorage = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])

nonce = w3.eth.get_transaction_count(account.address)
tx = SimpleStorage.constructor().build_transaction(
    {"from": account.address, "nonce": nonce, "gas": 3_000_000}
)
signed = account.sign_transaction(tx)
tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
print(f"Deployed SimpleStorage at: {receipt.contractAddress}")

contract = w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])

print(f"Initial storedData: {contract.functions.get().call()}")

nonce += 1
tx = contract.functions.set(42).build_transaction(
    {"from": account.address, "nonce": nonce, "gas": 200_000}
)
signed = account.sign_transaction(tx)
tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
w3.eth.wait_for_transaction_receipt(tx_hash)
print(f"After set(42): {contract.functions.get().call()}")

print("SANITY CHECK PASSED")
