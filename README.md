# Dual-Gate

A research project evaluating a two-gate access-control pipeline for smart-contract data ingestion. Solidity contracts (Hardhat 3) enforce **authentication** (Gate 1: signed requests) and **content integrity** (Gate 2: histogram drift detection) before a write is committed to an on-chain ledger, with a Python (web3.py) multi-agent harness that sweeps the design space and measures gas, latency, and security outcomes.

## Architecture

Three contracts, developed in phases:

| Contract | Role |
| --- | --- |
| `contracts/DualGate.sol` | Gate 1, standalone: ECDSA signature verification, phases, roles, per-agent nonces. Failed checks return `false` + emit `RequestRejected` (persistent log) — never revert. |
| `contracts/ContentAttestation.sol` | Gate 2, standalone: text→histogram drift detection. Integer basis-point math (no floats); distance compared unaveraged vs `threshold * NUM_BINS`; baseline updated only on accept. |
| `contracts/GatedLedger.sol` | Phase 3 wiring: `commitWrite()` runs Gate 1 (if `gate1Enabled`) then Gate 2 (if `gate2Enabled`), writes to `ledger[agent]` only if all enabled checks pass. Four modes via `setGateFlags`: `none`, `access-only`, `content-only`, `dual`. Nonce marked only on full accept; Gate 2 baseline updates only on accept. |

Signed-request digest:

```
toEthSignedMessageHash(keccak256(abi.encode(agent, phase(uint8), nonce, contentHash)))
```

## Setup

Requirements: Node.js (npm), Python 3.x, PowerShell (Windows) or any POSIX shell.

```powershell
npm install
python -m venv venv
.\venv\Scripts\activate          # PowerShell; or use .\venv\Scripts\python.exe directly
pip install web3 eth-account numpy pandas matplotlib
```

## Usage

Start the local node (keep it running for Python scripts):

```powershell
npx hardhat node
```

Run the test suites:

```powershell
npx hardhat test                 # Solidity tests (in-process EDR, no node needed)
.\venv\Scripts\python.exe -m unittest discover -s harness\tests
```

Deploy and register agents (manual path):

```powershell
npx hardhat run scripts/deploy_gatedledger.js --network localhost
.\venv\Scripts\python.exe scripts\register_agents.py <address>
```

## Phase 5 experiment

```powershell
.\venv\Scripts\python.exe scripts\run_experiment.py      # full grid: 128 runs, ~4600 txs
.\venv\Scripts\python.exe scripts\run_experiment.py --quick   # smoke test: 8 runs
```

The runner deploys its own `GatedLedger` per `k` (bin count) via web3.py, registers roles, sets thresholds + baselines, then fires a mix of legitimate and attack traffic over the grid: 2 k × 4 configs × 2 θ × 2 n × 4 drift factors. Every transaction records config, k, θ, n, drift factor, kind, attack row, agent role, nonce, `gas_used`, `latency_ms`, distance vs allowance, predicted vs actual outcome + reason, and correctness. Results land in `results/experiment.csv` (regenerated, git-ignored).

Offline predictions replicate the contract logic exactly (signature/phase/role/nonce + drift, nonce consumed only on full accept); in the reference run, 100% of 4608 rows matched on-chain outcomes.

### Headline results

- Gas per accepted commit: `none` ~59k < `access-only` ~91k < `dual` ~121k; rejected txs ~41–47k.
- Forgery / wrong-phase / wrong-role / content-substitution attacks are always blocked when Gate 1 is enabled.
- Replay attacks are blocked when Gate 1 is enabled — except when the original was rejected by Gate 2 (nonce not burned; a corrected re-submit is accepted by design).
- Drift attacks are blocked when Gate 2 is enabled and the drift factor > 1 (factor ≤ 1 lands at or under the allowance by construction).
- Gate 2 false-rejects legitimate traffic heavily at θ=50 (dual-mode acceptance 0.4%); θ=200 with k=8 improves it to 15.8% — the key cost of the content gate.

## Attack taxonomy

| Row | Attack | Blocked by |
| --- | --- | --- |
| 1 | Forged signature (attacker claims victim address) | Gate 1 |
| 2 | Wrong phase | Gate 1 |
| 3 | Wrong role | Gate 1 |
| 4 | Replayed nonce | Gate 1 |
| 5 | Drifted content (histogram far outside allowance) | Gate 2 |
| 6 | Content substitution (signature over A, payload B) | Gate 1 |

## Repository layout

```
contracts/     Solidity sources
test/          Hardhat/Mocha attack-taxonomy tests
harness/       Python: features, encoding, attacks, traffic, agents (+ unit tests)
scripts/       Deploy, register, sanity check, gas comparison, experiment runner
```

## Notes

- `harness/agents_local.json` holds dev-only generated keypairs — never commit it (git-ignored).
- Developer/environment gotchas (Hardhat 3 quirks, web3 v7 transaction-dict requirements, EIP-191 signing) are documented in `AGENTS.md`.
