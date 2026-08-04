"""Multi-agent research harness for the dual-gate pipeline.

Modules:
  encoding  — digest construction, EIP-191 signing, hashing (pure)
  features  — text -> basis-point histogram, k bins summing to 10,000 (pure)
  traffic   — normal (legitimate) per-role request generation
  attacks   — attack taxonomy rows 1-6 request generators
  agents    — role keypair generation + on-chain registration (web3)
"""

__version__ = "0.1.0"
