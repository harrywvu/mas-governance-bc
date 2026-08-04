# AGENTS.md

## Project

A research project ("dual-gate") using Solidity contracts (Hardhat) with a Python research client (web3.py). The project lives at the repository root (was `dual-gate-project/`, moved to root). OpenZeppelin contracts are installed for signature verification; do not hand-roll crypto.

## Environment (Windows, PowerShell)

- Shell is PowerShell 5.1 — no `&&`; chain with `;` or `if ($?) { ... }`.
- Python: venv at `venv/` (do not use a different interpreter). Run `.\venv\Scripts\python.exe` or activate with `.\venv\Scripts\activate`.
- Python deps: `web3 eth-account numpy pandas matplotlib`.

## Hardhat 3 gotchas (verified, easy to get wrong)

- Hardhat is **v3** (not v2). `npx hardhat init` fails in non-interactive shells (HHE11); create structure manually.
- Project is **ESM**: `"type": "module"` in package.json. Scripts use `import`, not `require`.
- Use `@nomicfoundation/hardhat-toolbox-mocha-ethers` — the old `@nomicfoundation/hardhat-toolbox` is incompatible with Hardhat 3.
- Config (`hardhat.config.js`) uses `defineConfig` with a `plugins` array; local network type is `"edr-simulated"` (not the old plain object).
- In scripts/tests, `network.connect()` is **async** — must `await`; it's deprecated, prefer `network.getOrCreate()` or `network.create()`. Ethers helpers live on `client.ethers` (e.g. `client.ethers.getSigners()`, `getContractFactory`, `deployContract`), not a global `hre.ethers`.
- Solidity is **0.8.28** — required: OpenZeppelin 5.6 uses `mcopy` (Cancun EVM), so older solc fails to compile OZ `Bytes.sol`.
- OZ 5.6 `ECDSA.tryRecover` returns **3 values** `(address, RecoverError, bytes32)` — destructure with a blank for the third.
- Signature tests: sign the 32-byte digest with `signer.signMessage(digestBytes)` — Hardhat's `eth_sign` applies the EIP-191 prefix, matching `MessageHashUtils.toEthSignedMessageHash` on-chain. Never re-sign or prefix client-side.
- Compile: `npx hardhat compile` at repo root.
- Tests: `npx hardhat test` (Mocha/Chai via `@nomicfoundation/hardhat-mocha`), runs in-process on `edr-simulated` network — no node needed for tests.
- Local node (port 8545): `npx hardhat node` — run as background process, output to log file (`hardhat-node.log`); keep it running for Python scripts.
- Deploy to local node: `npx hardhat run scripts/deploy.js --network localhost`.
- Known local node account #0 key (used by scripts): `0xac0974...2ff80` — dev only, 10000 ETH.

## Commands

- Sanity check (web3.py ↔ Hardhat node): `.\venv\Scripts\python.exe scripts\sanity_check.py` — requires the node running; script deploys its own contract via web3.py.
- Tests: `npx hardhat test` (in-process EDR, no node needed).
- Gas four-way comparison: `npx hardhat run scripts/gas_comparison.js` (in-process EDR).

## Contract architecture (Phases 1–3)

- `contracts/DualGate.sol` — Gate 1 standalone: signed requests (ECDSA), phases, roles, nonces. Failed checks return false + emit `RequestRejected` (persistent log), never revert.
- `contracts/ContentAttestation.sol` — Gate 2 standalone: histogram drift. Integer basis-point math (no floats), distance compared unaveraged vs `threshold * NUM_BINS`, baseline updated only on accept.
- `contracts/GatedLedger.sol` — Phase 3 wiring: one contract, `commitWrite()` runs Gate 1 (if `gate1Enabled`) then Gate 2 (if `gate2Enabled`), writes to `ledger[agent]` only if all enabled checks pass. Four modes (none/access-only/content-only/dual) via `setGateFlags` on a single deployment. Nonce marked only on full accept; gate2 baseline updates only on accept. Enum numbering: Role {None,Monitor,Analyze,Admin,Report} = 0–4, Phase {Monitor,Analyze,Admin,Report} = 0–3.
- Tests mirror the attack taxonomy: `test/DualGate.js` rows 1–4, `test/ContentAttestation.js` normal/drifted/at-threshold, `test/GatedLedger.js` all four flag modes.
- Signed-request digest: `toEthSignedMessageHash(keccak256(abi.encode(agent, phase(uint8), nonce, contentHash)))` — tests reproduce it via `AbiCoder.encode(["address","uint8","uint256","bytes32"], ...)` then `signer.signMessage(getBytes(digest))`.

## Python harness (Phase 4)

- `harness/features.py` — pure text→histogram: 4 word-length bins normalized to basis points summing to exactly 10,000 (largest-remainder rounding). No web3/numpy imports (unit-testable offline).
- `harness/encoding.py` — `compute_digest`, `sign_digest`, `content_hash`. Signing: `Account.sign_message(encode_defunct(32-byte-digest))` — eth_account applies the EIP-191 prefix to a 32-byte body, matching on-chain `toEthSignedMessageHash`; **do not** double-prefix or use `signHash` here.
- `harness/attacks.py` — row generators 1–6 (forged signature, wrong phase, wrong role, replayed nonce, drifted content, content substitution); each returns a submit-ready request dict tagged with `row` + `expected_reason`.
- `harness/traffic.py` — per-role normal traffic generator (seeded numpy RandomState; role vocabularies engineered so each role lands in a different histogram region).
- `harness/agents.py` — `create_agents()` (one `Account.create()` per role) + `register_agents()` (owner-only assignRole + threshold + baseline). Keypairs persisted to `harness/agents_local.json` (dev only).
- Python unit tests: `.\venv\Scripts\python.exe -m unittest discover -s harness\tests` — run with `PYTHONPATH` = repo root set if not running from repo root (PowerShell: `$env:PYTHONPATH="<root>"`).
- Deploy GatedLedger to the local node: `npx hardhat run scripts/deploy_gatedledger.js --network localhost` (prints address). Register agents: `.\venv\Scripts\python.exe scripts\register_agents.py <address>` (requires node running).
- **Do not add .pyc / agents_local.json to anything that would be committed** — `harness/agents_local.json` holds private keys (dev-only, generated per run).
- Cross-check gotcha: `keccak(text=...).hex()` and `signature.hex()` have **no `0x` prefix**; the harness prefixes explicitly since web3/ABI encoders and the contract expect 0x-prefixed hex.

## Phase 5 experiment

- Runner: `.\venv\Scripts\python.exe scripts\run_experiment.py` (requires node running). Grid = 2 k × 4 configs × 2 θ × 2 n × 4 drift factors = 128 runs × ~36 txs ≈ 4600 txs; ~6 min. `--quick` = 1 k × 1 θ × 1 n × 2 drift = 8 runs for smoke testing.
- The runner deploys its own GatedLedger per k (via web3.py, not `deploy_gatedledger.js`), registers roles, sets thresholds + baselines (`estimate_baseline`, seed 11) per run — no manual deploy needed.
- Every tx row records: config, k, θ, n, drift factor, kind (legit/attack), attack row, agent role, nonce, `gas_used`, `latency_ms`, distance vs allowance, predicted vs actual outcome + reason, and `correct`. Saved to `results/experiment.csv` (periodic + final dump, single DataFrame).
- Predictions replicate contract logic offline (signature/phase/role/nonce + drift) — nonce is consumed **only on full accept**, mirroring the contract; 100% of 4608 rows matched on-chain outcomes in the reference run.
- Key observed results: none-mode commits are cheapest per accepted tx (~59k); access-only committed ~91k; dual committed ~121k; rejected txs ~41–47k. Rows 1–3, 6 always blocked iff gate1 enabled; row4 (replay) blocked iff gate1 enabled except when the original was gate2-rejected (nonce not burned — corrected re-submit is accepted by design); row5 blocked iff gate2 enabled and factor > 1 (factor ≤ 1 is at/under allowance by construction). Gate-2 false-rejection of legit traffic is high at θ=50 and improves at θ=200/k=8 (acceptance in dual: 0.4% → 15.8%).
- Gotchas hit during build: raw web3 tx dicts need explicit `gas`/`gasPrice`/`nonce` (web3 v7 `build_transaction` fills gas/price but not nonce); float histograms rejected by ABI — `make_drift_request` uses integer `int(factor*allowance)//2` deltas; attack generators take a `k` param (default 4) or they produce 4-bin histograms that break k=8 deployments; fresh contract deployments have NO roles → everything rejects with `Unauthorized`, so the runner calls `assignRole` in run setup.
