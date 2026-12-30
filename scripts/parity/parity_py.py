"""Run one batch of parity mutations through the Python implementation.

Reads JSON on stdin: {"receipt": [...], "receipt_pre": [...], "gate": [...], "delivery": [...]}
Writes JSON on stdout with the result code from each implementation.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from valid8tion_x402 import (  # noqa: E402
    create_precheck_gate,
    verify_delivery_evidence,
    verify_receipt_first_v2,
    verify_receipt_first_v2_pre_settlement,
)


def main():
    batch = json.load(sys.stdin)
    out = {"receipt": [], "receipt_pre": [], "gate": [], "delivery": []}
    for case in batch.get("receipt", []):
        out["receipt"].append(verify_receipt_first_v2(case)["result"])
    for case in batch.get("receipt_pre", []):
        out["receipt_pre"].append(verify_receipt_first_v2_pre_settlement(case)["result"])
    for item in batch.get("gate", []):
        gate = create_precheck_gate(
            {
                "mode": "enforce",
                "jwks": item["jwks"],
                "policy_object": item["policyObject"],
                "public_suffixes": item["publicSuffixes"],
                "now": lambda value=item["now"]: value,
                "requested_url": item["requestedUrl"],
            }
        )
        out["gate"].append(gate.check(item["context"])["code"])
    for case in batch.get("delivery", []):
        out["delivery"].append(verify_delivery_evidence(case)["result"])
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
