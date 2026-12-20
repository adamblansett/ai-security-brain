"""Synthesize dry-run Terraform, SCIM 2.0 BulkRequest, GitHub PR, and WAF patches."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

PATCH_KINDS = frozenset({"terraform_hcl", "scim_bulk", "github_pr", "waf_rule"})

_UNSAFE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-rf\s+/"), "Destructive root filesystem delete detected"),
    (re.compile(r"curl\s+[^|]+\|\s*(?:ba)?sh"), "Piped remote script execution detected"),
    (re.compile(r"\bDROP\s+DATABASE\b", re.I), "Destructive DROP DATABASE statement detected"),
    (re.compile(r"\bkubectl\s+delete\s+namespace\b", re.I), "Namespace deletion detected"),
    (re.compile(r'"0\.0\.0\.0/0"\s*#?\s*allow\s+all', re.I), "Overly permissive wildcard CIDR"),
]


def verify_patch_safety(diff_text: str) -> tuple[bool, list[str]]:
    """Static guardrail blocking unsafe shell/SQL/IAC patterns before HITL staging."""
    violations: list[str] = []
    for pattern, message in _UNSAFE_PATTERNS:
        if pattern.search(diff_text):
            violations.append(message)
    return (len(violations) == 0, violations)


def synthesize_patch(
    *,
    patch_kind: str,
    title: str,
    resource_key: str,
    rule_id: str = "BRAIN-GENERIC",
    estimated_risk_reduction_pct: float = 45.0,
) -> dict[str, Any]:
    """Generate a dry-run, reviewable remediation diff with rollback plan and SHA-256."""
    if patch_kind not in PATCH_KINDS:
        raise ValueError(f"Unsupported patch_kind: {patch_kind}")

    safe_res = re.sub(r"[^a-zA-Z0-9_-]", "_", resource_key)[:64]

    if patch_kind == "terraform_hcl":
        unified_diff = (
            f"--- a/infra/{safe_res}.tf\n"
            f"+++ b/infra/{safe_res}.tf\n"
            f"@@ -1,6 +1,12 @@\n"
            f' resource "aws_s3_bucket_public_access_block" "{safe_res}" {{\n'
            f'   bucket = "{resource_key}"\n'
            f"-  block_public_acls       = false\n"
            f"-  block_public_policy     = false\n"
            f"+  block_public_acls       = true\n"
            f"+  block_public_policy     = true\n"
            f"+  ignore_public_acls      = true\n"
            f"+  restrict_public_buckets = true\n"
            f" }}\n"
        )
        rollback_plan = (
            f"terraform state show aws_s3_bucket_public_access_block.{safe_res}; "
            "revert PR commit and run terraform plan."
        )
        verification_cmd = f"terraform plan -target=aws_s3_bucket_public_access_block.{safe_res}"
    elif patch_kind == "scim_bulk":
        bulk = {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
            "failOnErrors": 1,
            "Operations": [
                {
                    "method": "PATCH",
                    "path": f"/Users/{resource_key}",
                    "bulkId": f"revoke-{safe_res}",
                    "data": {
                        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [
                            {"op": "replace", "path": "active", "value": False},
                            {"op": "remove", "path": 'roles[value eq "admin"]'},
                        ],
                    },
                }
            ],
        }
        unified_diff = json.dumps(bulk, indent=2)
        rollback_plan = (
            "Submit SCIM PATCH setting active=true and re-assign approved "
            f"least-privilege role for {resource_key}."
        )
        verification_cmd = (
            f"GET /scim/v2/Users/{resource_key} (confirm active=false, zero admin roles)"
        )
    elif patch_kind == "github_pr":
        unified_diff = (
            f"--- a/.github/workflows/security.yml\n"
            f"+++ b/.github/workflows/security.yml\n"
            f"@@ -1,5 +1,9 @@\n"
            f"+permissions:\n"
            f"+  contents: read\n"
            f" jobs:\n"
            f"   deploy:\n"
            f"-    uses: actions/checkout@v4\n"
            f"+    uses: actions/checkout@v7\n"
            f"+    env:\n"
            f"+      SECRET_REF: ${{{{ secrets.{safe_res.upper()} }}}}\n"
        )
        rollback_plan = (
            f"Revert pull request touching {resource_key}; rotate any previously "
            "exposed secret in Secret Manager."
        )
        verification_cmd = "gh pr checks --watch (read-only status check)"
    else:
        unified_diff = (
            f"# WAF / Edge Rate-Limit Policy for {resource_key} ({rule_id})\n"
            f"rule: block_unauthenticated_spike_{safe_res}\n"
            f"action: challenge_and_rate_limit\n"
            f"threshold: 60 req / 60s per IP\n"
            f"egress_allowlist:\n"
            f"  - approved-api.internal\n"
        )
        rollback_plan = (
            f"Disable WAF rule block_unauthenticated_spike_{safe_res} via edge control plane."
        )
        verification_cmd = "Review edge WAF sampled telemetry logs for false-positive 429 rate."

    is_safe, violations = verify_patch_safety(unified_diff)
    if not is_safe:
        raise ValueError("Patch blocked by safety guardrail: " + "; ".join(violations))

    content_sha256 = hashlib.sha256(unified_diff.encode("utf-8")).hexdigest()
    return {
        "patch_kind": patch_kind,
        "title": title,
        "unified_diff": unified_diff,
        "rollback_plan": rollback_plan,
        "verification_cmd": verification_cmd,
        "estimated_risk_reduction_pct": max(0.0, min(100.0, estimated_risk_reduction_pct)),
        "safety_verified": True,
        "content_sha256": content_sha256,
    }
