from eth_account import Account

from harness.attacks import (
    row1_forged_signature,
    row2_wrong_phase,
    row3_wrong_role,
    row4_replayed_nonce,
    row5_drifted_content,
    row6_content_substitution,
)
from harness.traffic import generate_normal

agents = {n: Account.create() for n in ["monitor", "analyze", "admin", "report"]}
norm = generate_normal("monitor", 3, seed=42, agents=agents)
for r in norm:
    assert sum(r["histogram"]) == 10000 and r["signature"] is not None
print("normal traffic: 3 requests, histograms sum 10000, signed OK")

v = agents["monitor"].address
reqs = [
    row1_forged_signature(Account.create(), v, 0, 1, "hello world"),
    row2_wrong_phase(agents["monitor"], 1, 2, "hello world"),
    row3_wrong_role(agents["admin"], 0, 3, "hello world"),
    row4_replayed_nonce(agents["monitor"], 0, 4, "hello world"),
    row5_drifted_content(agents["monitor"], 0, 5),
    row6_content_substitution(agents["monitor"], 0, 6, "good content", "evil content"),
]
for r in reqs:
    print(
        f"row {r['row']}: sig={r['signature'][:18]}... hash={r['content_hash'][:18]}... "
        f"reason={r.get('expected_reason')}"
    )
