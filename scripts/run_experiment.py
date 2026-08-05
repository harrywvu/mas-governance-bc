"""Phase 5 experiment: full sweep over configs x (n, k, drift, theta).

For every run: fire a mix of legitimate and attack requests at GatedLedger
through web3.py and record per-transaction gas, wall-clock latency, and
outcome (committed/rejected + reason) alongside the expected outcome.

All rows accumulate into ONE pandas DataFrame (saved as results/experiment.csv).

Grid: 4 configs x 2 n x 2 k x 4 drift x 2 theta = 128 runs.
"""

import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pandas as pd
from eth_account import Account
from web3 import Web3

from harness.attacks import (
    make_drift_request,
    row1_forged_signature,
    row2_wrong_phase,
    row3_wrong_role,
    row6_content_substitution,
)
from harness.encoding import ROLE, PHASE, compute_digest, recover_signer
from harness.traffic import estimate_baseline, generate_normal

RPC_URL = "http://127.0.0.1:8545"
OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ATTACKER_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"
AGENTS_FILE = os.path.join(ROOT, "harness", "agents_local.json")
ARTIFACT_PATH = os.path.join(ROOT, "artifacts", "contracts", "GatedLedger.sol", "GatedLedger.json")
OUT_CSV = os.path.join(ROOT, "results", "experiment.csv")

ROLE_NAMES = ["monitor", "analyze", "admin", "report"]

CONFIGS = [
    ("none", False, False),
    ("access-only", True, False),
    ("content-only", False, True),
    ("dual", True, True),
]
N_VALUES = [20, 40]
K_VALUES = [4, 8]
THETA_VALUES = [50, 200]
DRIFT_VALUES = [0.8, 1.0, 2.0, 4.0]

REASON_NAMES = {
    0: "InvalidSignature",
    1: "WrongPhase",
    2: "UnauthorizedRole",
    3: "NonceReused",
    4: "Unauthorized",
    5: "DriftExceeded",
}


def load_contract(w3, artifact):
    return w3.eth.contract(abi=artifact["abi"])


def predict_outcome(g1, g2, req, baseline, theta, k, used_nonces, current_phase):
    """Replicate contract logic offline against the same inputs.

    Returns ("committed", None) or ("rejected", reason).
    """
    if g1:
        digest = compute_digest(req["agent"], req["phase"], req["nonce"], req["content_hash"])
        signer = recover_signer(digest, req["signature"])
        if signer.lower() != req["agent"].lower():
            return "rejected", "InvalidSignature"
        if req["phase"] != current_phase:
            return "rejected", "WrongPhase"
        if req["role"] != ROLE["monitor"] + req["phase"]:
            return "rejected", "UnauthorizedRole"
        nonce_key = (req["agent"].lower(), req["nonce"])
        if nonce_key in used_nonces:
            return "rejected", "NonceReused"

    if g2:
        distance = sum(abs(h - b) for h, b in zip(req["histogram"], baseline))
        if distance > theta * k:
            return "rejected", "DriftExceeded"

    # Nonce is only consumed on full accept (matches contract: gate2 rejections
    # do not burn the nonce).
    if g1:
        used_nonces.add((req["agent"].lower(), req["nonce"]))
    return "committed", None


def parse_outcome(w3, contract, receipt):
    """Read the committed/rejected outcome + reason from receipt logs."""
    for event_name in ("RequestRejected", "AttestationRejected"):
        try:
            events = contract.events[event_name]().process_receipt(receipt)
        except Exception:
            continue
        if events:
            reason = REASON_NAMES.get(events[0]["args"]["reason"], "?")
            return "rejected", reason
    try:
        events = contract.events.ContentCommitted().process_receipt(receipt)
    except Exception:
        events = []
    if events:
        return "committed", None
    return "committed", None


def send_and_record(w3, contract, sender_account, fn, row, run, used_nonces, theta, k):
    """Send one commitWrite and append a DataFrame row."""
    req = dict(row["request"])
    req["role"] = row["agent_role"]  # attacks carry role=None in the dict; use the real role
    baseline = contract.functions.getBaseline(req["role"]).call()
    current_phase = int(contract.functions.currentPhase().call())
    predicted, pred_reason = predict_outcome(
        run["g1"], run["g2"], req, baseline, theta, k, used_nonces, current_phase
    )

    tx = fn.build_transaction({"from": sender_account.address, "gas": 300000,
                               "nonce": w3.eth.get_transaction_count(sender_account.address)})
    signed = sender_account.sign_transaction(tx)
    t0 = time.perf_counter()
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    latency_ms = (time.perf_counter() - t0) * 1000

    actual, reason = parse_outcome(w3, contract, receipt)

    run["rows"].append(
        {
            "run_id": run["id"],
            "config": run["config"],
            "gate1_enabled": run["g1"],
            "gate2_enabled": run["g2"],
            "n": run["n"],
            "k": k,
            "theta": theta,
            "drift_factor": row["drift_factor"],
            "kind": row["kind"],
            "attack_row": row.get("attack_row"),
            "agent_role": row["agent_role"],
            "current_phase": current_phase,
            "nonce": req["nonce"],
            "gas_used": receipt.gasUsed,
            "latency_ms": round(latency_ms, 2),
            "distance": sum(abs(h - b) for h, b in zip(req["histogram"], baseline)),
            "allowance": theta * k,
            "predicted": predicted,
            "predicted_reason": pred_reason,
            "actual": actual,
            "actual_reason": reason,
            "correct": (predicted == actual) and (pred_reason == reason),
            "tx_hash": tx_hash.hex(),
        }
    )


def advance_phase(w3, contract, owner, run):
    """Advance the owner-controlled turn clock and account for the change."""
    before = int(contract.functions.currentPhase().call())
    fn = contract.functions.advancePhase()
    tx = fn.build_transaction({"from": owner.address,
                               "nonce": w3.eth.get_transaction_count(owner.address)})
    receipt = w3.eth.wait_for_transaction_receipt(
        w3.eth.send_raw_transaction(owner.sign_transaction(tx).raw_transaction)
    )
    events = contract.events.PhaseAdvanced().process_receipt(receipt)
    after = int(contract.functions.currentPhase().call())
    expected = (before + 1) % len(PHASE)
    if after != expected or len(events) != 1:
        raise RuntimeError(f"phase advance failed: expected {expected}, got {after}")
    run["turn_changes"] += 1


def main():
    quick = "--quick" in sys.argv
    if quick:
        global N_VALUES, K_VALUES, THETA_VALUES, DRIFT_VALUES
        N_VALUES, K_VALUES, THETA_VALUES, DRIFT_VALUES = [20], [4], [200], [1.0, 4.0]

    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    if not w3.is_connected():
        sys.exit("ERROR: local node not running (npx hardhat node)")

    with open(AGENTS_FILE) as f:
        saved = json.load(f)
    agents = {name: Account.from_key(saved["agents"][name]["private_key"]) for name in ROLE_NAMES}
    attacker = Account.from_key(ATTACKER_KEY)
    owner = Account.from_key(OWNER_KEY)

    os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)

    print("Funding agents and attacker...")
    fund = [owner, *agents.values(), attacker]
    for acct in fund:
        balance = w3.eth.get_balance(acct.address)
        if balance < w3.to_wei(1, "ether"):
            tx = {"from": owner.address, "to": acct.address, "value": w3.to_wei(2, "ether"),
                  "nonce": w3.eth.get_transaction_count(owner.address),
                  "gas": 21000, "gasPrice": w3.eth.gas_price}
            signed = owner.sign_transaction(tx)
            w3.eth.send_raw_transaction(signed.raw_transaction)

    with open(ARTIFACT_PATH) as f:
        artifact = json.load(f)

    rows = []
    run_id = 0

    for k in K_VALUES:
        baseline_estimates = {role: estimate_baseline(role, k, seed=11) for role in ROLE_NAMES}
        print(f"\n=== k = {k} ===")
        print("Estimated per-role baselines:")
        for role, bl in baseline_estimates.items():
            print(f"  {role}: {bl}")

        # Deploy once per k; every run re-initializes flags, thresholds, baselines.
        deploy_tx = contract_bytecode(w3, artifact, owner, k)
        contract = w3.eth.contract(address=deploy_tx, abi=artifact["abi"])
        print(f"Deployed GatedLedger(k={k}) at {contract.address}")

        nonce_counters = {role: 0 for role in ROLE_NAMES}

        for config, g1, g2 in CONFIGS:
            for theta in THETA_VALUES:
                for n in N_VALUES:
                    for drift in DRIFT_VALUES:
                        run_id += 1
                        used_nonces = set()
                        run = {"id": run_id, "config": config, "g1": g1, "g2": g2,
                               "n": n, "rows": [], "turn_changes": 0}

                        # --- run setup ---
                        setup = [
                            contract.functions.setGateFlags(g1, g2),
                        ]
                        for role in ROLE_NAMES:
                            setup.append(contract.functions.assignRole(
                                agents[role].address, ROLE[role]))
                            setup.append(contract.functions.setThreshold(ROLE[role], theta))
                            setup.append(contract.functions.initBaseline(
                                ROLE[role], baseline_estimates[role]))
                        for fn in setup:
                            tx = fn.build_transaction({"from": owner.address,
                                                       "nonce": w3.eth.get_transaction_count(owner.address)})
                            w3.eth.wait_for_transaction_receipt(
                                w3.eth.send_raw_transaction(owner.sign_transaction(tx).raw_transaction))

                        # --- legitimate traffic ---
                        if int(contract.functions.currentPhase().call()) != PHASE["monitor"]:
                            raise RuntimeError("run must begin on the Monitor turn")
                        replayed = None
                        for role in ROLE_NAMES:
                            count = n // len(ROLE_NAMES)
                            reqs = generate_normal(
                                role, count,
                                nonce_start=nonce_counters[role],
                                seed=run_id * 1000 + ROLE[role],
                                agents={role: agents[role]}, k=k, phase=PHASE[role],
                            )
                            for r in reqs:
                                nonce_counters[role] += 1
                                fn = contract.functions.commitWrite(
                                    r["agent"], r["phase"], r["nonce"], r["content_hash"],
                                    r["signature"], r["histogram"],
                                )
                                send_and_record(w3, contract, agents[role], fn,
                                                {"kind": "legit", "request": r,
                                                 "agent_role": ROLE[role], "drift_factor": None},
                                                run, used_nonces, theta, k)
                                if replayed is None and role == "monitor":
                                    replayed = (role, r)
                            # A role's batch ends its scheduled turn. Advancing after
                            # Report wraps back to Monitor so attack rows retain their
                            # established phase semantics and the next run starts cleanly.
                            advance_phase(w3, contract, owner, run)

                        if run["turn_changes"] == 0:
                            raise RuntimeError(f"run {run_id}: turn clock never advanced")
                        if int(contract.functions.currentPhase().call()) != PHASE["monitor"]:
                            raise RuntimeError("turn clock did not wrap to Monitor")
                        print(f"  run {run_id}: turn changes={run['turn_changes']}")

                        # --- attacks ---
                        monitor = agents["monitor"]
                        admin = agents["admin"]
                        bl_monitor = contract.functions.getBaseline(ROLE["monitor"]).call()

                        attack_specs = [
                            ("row1", row1_forged_signature(attacker, monitor.address,
                                                           PHASE["monitor"], nonce_counters["monitor"],
                                                           "forged content", k), "monitor", "monitor"),
                            ("row2", row2_wrong_phase(monitor, PHASE["analyze"],
                                                      nonce_counters["monitor"], "phase mismatch", k),
                             "monitor", "monitor"),
                            ("row3", row3_wrong_role(admin, PHASE["monitor"],
                                                     nonce_counters["admin"], "role mismatch", k),
                             "admin", "admin"),
                            ("row5", make_drift_request(monitor, PHASE["monitor"],
                                                        nonce_counters["monitor"], bl_monitor,
                                                        theta * k, drift), "monitor", "monitor"),
                            ("row6", row6_content_substitution(monitor, PHASE["monitor"],
                                                               nonce_counters["monitor"],
                                                               "signed original", "substituted content", k),
                             "monitor", "monitor"),
                        ]
                        for attack_row, req, signer_role, agent_role in attack_specs:
                            nonce_counters[signer_role] += 1
                            fn = contract.functions.commitWrite(
                                req["agent"], req["phase"], req["nonce"], req["content_hash"],
                                req["signature"], req["histogram"],
                            )
                            send_and_record(w3, contract, agents[signer_role], fn,
                                            {"kind": "attack", "attack_row": attack_row,
                                             "request": req, "agent_role": ROLE[agent_role],
                                             "drift_factor": drift},
                                            run, used_nonces, theta, k)

                        # --- row4: replay a legit monitor request ---
                        role, r = replayed
                        fn = contract.functions.commitWrite(
                            r["agent"], r["phase"], r["nonce"], r["content_hash"],
                            r["signature"], r["histogram"],
                        )
                        send_and_record(w3, contract, agents[role], fn,
                                        {"kind": "attack", "attack_row": "row4",
                                         "request": r, "agent_role": ROLE[role],
                                         "drift_factor": drift},
                                            run, used_nonces, theta, k)

                        for recorded in run["rows"]:
                            recorded["turn_changes"] = run["turn_changes"]
                        rows.extend(run["rows"])
                        if run_id % 8 == 0:
                            total_runs = (len(CONFIGS) * len(THETA_VALUES) * len(N_VALUES)
                                          * len(DRIFT_VALUES) * len(K_VALUES))
                            print(f"  run {run_id}/{total_runs} done ({config}, theta={theta}, n={n}, drift={drift})")
                            pd.DataFrame(rows).to_csv(OUT_CSV, index=False)

    df = pd.DataFrame(rows)
    os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)
    df.to_csv(OUT_CSV, index=False)
    print(f"\nSaved {len(df)} rows to {OUT_CSV}")

    print("\nSummary:")
    print(f"  runs: {df['run_id'].nunique()}  txs: {len(df)}")
    print(f"  correct predictions: {df['correct'].sum()}/{len(df)}")
    print("\nBy config x kind (mean gas):")
    print(df.groupby(["config", "kind"])["gas_used"].mean().round(0).unstack())
    print("\nBy config x kind (attack blocked rate):")
    attack_expected = df[(df["kind"] == "attack")].copy()
    attack_expected["blocked"] = (attack_expected["actual"] == "rejected").astype(int)
    print(attack_expected.groupby(["config", "attack_row"])["blocked"].mean().unstack())


def contract_bytecode(w3, artifact, owner, k):
    ctor = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    tx = ctor.constructor(owner.address, k).build_transaction(
        {"from": owner.address, "nonce": w3.eth.get_transaction_count(owner.address), "gas": 3000000}
    )
    signed = owner.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    return receipt.contractAddress


if __name__ == "__main__":
    main()
