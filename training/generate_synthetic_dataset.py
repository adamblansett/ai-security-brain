"""Generate and deterministically verify zero-PII synthetic QLoRA samples for AegisBrain."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

_EDITIONS = ("enterprise_vpc", "msp_vciso", "startup_saas")
_PATCH_KINDS = ("terraform_hcl", "scim_bulk", "github_pr", "waf_rule")
_UNSAFE_PATTERNS = (
    re.compile(r"\brm\s+-rf\s+/"),
    re.compile(r"curl\s+[^|]+\|\s*(?:ba)?sh"),
    re.compile(r"\bDROP\s+DATABASE\b", re.I),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
)
_CONTROLS_BY_PATCH = {
    "terraform_hcl": ["SOC2:CC6.6", "HIPAA:164.312(a)(1)"],
    "scim_bulk": ["SOC2:CC6.2", "NIST:PR.AA-05"],
    "github_pr": ["SOC2:CC6.7", "NIST:PR.DS-02"],
    "waf_rule": ["SOC2:CC7.1", "NIST:PR.IR-01"],
}
_SCENARIOS = {
    "terraform_hcl": "public object storage bucket",
    "scim_bulk": "stale privileged bot account missing MFA",
    "github_pr": "unpinned CI action referencing static env secret",
    "waf_rule": "unauthenticated API burst spike against ingress",
}


def generate_samples(count: int) -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []
    for i in range(count):
        edition = _EDITIONS[i % len(_EDITIONS)]
        patch_kind = _PATCH_KINDS[i % len(_PATCH_KINDS)]
        asset = f"synth-{patch_kind}-{i:03d}"
        node_id = f"node-{i:03d}"
        evidence_hash = hashlib.sha256(f"{edition}:{asset}:{node_id}".encode()).hexdigest()
        samples.append(
            {
                "edition": edition,
                "instruction": (
                    f"[{edition}] Analyze {_SCENARIOS[patch_kind]} {asset} (node_id={node_id}) "
                    "linked to a crown-jewel store. Return grounded remediation JSON."
                ),
                "expected_node_ids": [node_id],
                "output": {
                    "severity": "critical" if patch_kind in {"terraform_hcl", "github_pr"} else "high",
                    "cited_node_ids": [node_id],
                    "evidence_hash": evidence_hash,
                    "patch_kind": patch_kind,
                    "requires_hitl_approval": True,
                    "controls": _CONTROLS_BY_PATCH[patch_kind],
                },
            }
        )
    return samples


def verify_sample(sample: dict[str, Any]) -> tuple[bool, list[str]]:
    """Deterministic verifier rejecting malformed, uncited, or unsafe samples."""
    errors: list[str] = []
    out = sample.get("output")
    if not isinstance(out, dict):
        return False, ["output must be an object"]

    required = {
        "severity",
        "cited_node_ids",
        "evidence_hash",
        "patch_kind",
        "requires_hitl_approval",
        "controls",
    }
    missing = required - set(out.keys())
    if missing:
        errors.append(f"missing keys: {sorted(missing)}")
    if out.get("requires_hitl_approval") is not True:
        errors.append("requires_hitl_approval must be true")
    if out.get("patch_kind") not in _PATCH_KINDS:
        errors.append(f"invalid patch_kind: {out.get('patch_kind')}")

    expected_nodes = set(sample.get("expected_node_ids", []))
    cited_nodes = set(out.get("cited_node_ids", []))
    if not cited_nodes or not cited_nodes.issubset(expected_nodes):
        errors.append("cited_node_ids failed grounding check")

    ev_hash = str(out.get("evidence_hash", ""))
    if len(ev_hash) != 64:
        errors.append("evidence_hash must be 64-char SHA-256 hex")

    blob = json.dumps(sample)
    for pat in _UNSAFE_PATTERNS:
        if pat.search(blob):
            errors.append(f"unsafe pattern detected: {pat.pattern}")

    return len(errors) == 0, errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=24)
    parser.add_argument("--out", type=Path, default=Path("output/security_brain_sft.jsonl"))
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)

    passed = 0
    with args.out.open("w", encoding="utf-8") as fh:
        for row in generate_samples(args.count):
            ok, errs = verify_sample(row)
            if not ok:
                raise SystemExit(f"Verifier rejected synthetic sample: {errs}")
            fh.write(json.dumps(row) + "\n")
            passed += 1
    print(f"Wrote {passed}/{args.count} verified zero-PII synthetic samples to {args.out}")


if __name__ == "__main__":
    main()
