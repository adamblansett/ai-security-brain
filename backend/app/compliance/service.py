"""SOC 2 TSC, HIPAA, GDPR, and NIST CSF 2.0 posture evaluation + HMAC-SHA256 bundles."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

from app.db.models import DriftFinding

_FRAMEWORK_BASELINES: dict[str, list[str]] = {
    "SOC 2 TSC": [
        "SOC2:CC6.1",
        "SOC2:CC6.2",
        "SOC2:CC6.3",
        "SOC2:CC6.6",
        "SOC2:CC6.7",
        "SOC2:CC7.1",
    ],
    "HIPAA": ["HIPAA:164.312(a)(1)", "HIPAA:164.312(d)"],
    "GDPR": ["GDPR:Art.32", "GDPR:Art.33"],
    "NIST CSF 2.0": [
        "NIST:PR.AA-01",
        "NIST:PR.AA-03",
        "NIST:PR.AA-05",
        "NIST:PR.DS-01",
        "NIST:PR.DS-02",
        "NIST:PR.IR-01",
    ],
}


def compute_compliance_posture(findings: list[DriftFinding]) -> dict[str, Any]:
    """Compute per-framework pass percentages from open drift findings."""
    failing_controls: set[str] = set()
    for f in findings:
        if f.status == "open":
            for code in f.control_codes or []:
                failing_controls.add(code)

    frameworks: list[dict[str, Any]] = []
    for name, controls in _FRAMEWORK_BASELINES.items():
        failed = [c for c in controls if c in failing_controls]
        passed = len(controls) - len(failed)
        pct = round((passed / max(1, len(controls))) * 100.0, 1)
        frameworks.append(
            {
                "framework": name,
                "controls_total": len(controls),
                "controls_passing": passed,
                "controls_failing": failed,
                "readiness_pct": pct,
            }
        )

    avg_pct = round(sum(fw["readiness_pct"] for fw in frameworks) / len(frameworks), 1)
    return {
        "overall_readiness_pct": avg_pct,
        "failing_control_count": len(failing_controls),
        "frameworks": frameworks,
    }


def compile_signed_evidence_bundle(
    *,
    tenant_slug: str,
    posture: dict[str, Any],
    graph_digest: str,
    audit_head_hash: str,
    signing_secret: str,
) -> dict[str, Any]:
    """Compile and HMAC-SHA256 sign a tamper-evident compliance evidence bundle."""
    payload = {
        "bundle_version": "1.0",
        "tenant_slug": tenant_slug,
        "generated_at": datetime.now(UTC).isoformat(),
        "graph_sha256_digest": graph_digest,
        "audit_chain_head_hash": audit_head_hash,
        "posture": posture,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical).hexdigest()
    signature = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "payload": payload,
        "payload_sha256": payload_sha256,
        "signature_hmac_sha256": signature,
        "algorithm": "HMAC-SHA256",
    }


def verify_signed_evidence_bundle(bundle: dict[str, Any], signing_secret: str) -> bool:
    """Verify HMAC-SHA256 signature and payload digest of a compliance evidence bundle."""
    payload = bundle.get("payload")
    if not isinstance(payload, dict):
        return False
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_digest = hashlib.sha256(canonical).hexdigest()
    expected_sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_digest, str(bundle.get("payload_sha256", ""))) and (
        hmac.compare_digest(expected_sig, str(bundle.get("signature_hmac_sha256", "")))
    )
