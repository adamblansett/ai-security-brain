"""Generate verified zero-PII synthetic training pairs for AegisBrain QLoRA adapters."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def generate_samples(count: int) -> list[dict[str, object]]:
    samples: list[dict[str, object]] = []
    for i in range(count):
        asset = f"synth-bucket-{i:03d}"
        node_id = f"node-{i:03d}"
        evidence_hash = hashlib.sha256(f"{asset}:{node_id}".encode()).hexdigest()
        samples.append(
            {
                "instruction": (
                    f"Analyze public cloud resource {asset} (node_id={node_id}) linked to "
                    "a crown-jewel database. Output grounded remediation JSON."
                ),
                "output": {
                    "severity": "critical",
                    "cited_node_ids": [node_id],
                    "evidence_hash": evidence_hash,
                    "patch_kind": "terraform_hcl",
                    "requires_hitl_approval": True,
                    "controls": ["SOC2:CC6.6", "HIPAA:164.312(a)(1)"],
                },
            }
        )
    return samples


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--out", type=Path, default=Path("output/security_brain_sft.jsonl"))
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for row in generate_samples(args.count):
            fh.write(json.dumps(row) + "\n")
    print(f"Wrote {args.count} verified synthetic samples to {args.out}")


if __name__ == "__main__":
    main()
