"""MSP executive reporting: JSON rollup, formula-safe RFC 4180 CSV, and pure-Python PDF 1.4."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.compliance.service import compute_compliance_posture
from app.db.models import ApprovalRequest, AttackPath, DriftFinding, GraphNode, Tenant


def _safe_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection by prefixing risky leading characters."""
    text = str(value)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return f"'{text}"
    return text


def _pdf_escape(text: str) -> str:
    sanitized = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)
    return sanitized.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


async def build_executive_summary(
    db: AsyncSession,
    *,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Aggregate posture metrics across one tenant or all MSP-managed tenants."""
    tenant_stmt = select(Tenant)
    node_stmt = select(GraphNode)
    ap_stmt = select(AttackPath).order_by(AttackPath.composite_score.desc()).limit(10)
    drift_stmt = select(DriftFinding)
    appr_stmt = select(ApprovalRequest)

    if tenant_id:
        tenant_stmt = tenant_stmt.where(Tenant.id == tenant_id)
        node_stmt = node_stmt.where(GraphNode.tenant_id == tenant_id)
        ap_stmt = ap_stmt.where(AttackPath.tenant_id == tenant_id)
        drift_stmt = drift_stmt.where(DriftFinding.tenant_id == tenant_id)
        appr_stmt = appr_stmt.where(ApprovalRequest.tenant_id == tenant_id)

    tenants = list((await db.execute(tenant_stmt)).scalars().all())
    nodes = list((await db.execute(node_stmt)).scalars().all())
    attack_paths = list((await db.execute(ap_stmt)).scalars().all())
    findings = list((await db.execute(drift_stmt)).scalars().all())
    approvals = list((await db.execute(appr_stmt)).scalars().all())

    severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.severity.lower()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    pending_approvals = sum(1 for a in approvals if a.status == "pending")
    approved_count = sum(1 for a in approvals if a.status == "approved")
    posture = compute_compliance_posture(findings)
    avg_risk = round(sum(n.risk_score for n in nodes) / len(nodes), 1) if nodes else 0.0

    return {
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "scope": tenant_id or "all_tenants",
        "tenant_count": len(tenants),
        "tenants": [{"id": t.id, "slug": t.slug, "name": t.name} for t in tenants],
        "graph_nodes_total": len(nodes),
        "average_risk_score": avg_risk,
        "attack_paths_count": len(attack_paths),
        "top_attack_paths": [
            {
                "id": ap.id,
                "composite_score": ap.composite_score,
                "hops": len(ap.hop_chain or []),
                "entry_node_id": ap.entry_node_id,
                "target_node_id": ap.target_node_id,
            }
            for ap in attack_paths[:5]
        ],
        "drift_findings_total": len(findings),
        "drift_by_severity": severity_counts,
        "compliance": posture,
        "approvals": {
            "total": len(approvals),
            "pending": pending_approvals,
            "approved": approved_count,
        },
    }


def render_executive_csv(summary: dict[str, Any]) -> str:
    """Render an executive security report as formula-injection-safe RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "metric", "value"])
    writer.writerow(["meta", "generated_at", _safe_csv_cell(summary["generated_at"])])
    writer.writerow(["meta", "scope", _safe_csv_cell(summary["scope"])])
    writer.writerow(["posture", "tenant_count", _safe_csv_cell(summary["tenant_count"])])
    writer.writerow(["posture", "graph_nodes_total", _safe_csv_cell(summary["graph_nodes_total"])])
    writer.writerow(
        ["posture", "average_risk_score", _safe_csv_cell(summary["average_risk_score"])]
    )
    writer.writerow(
        ["posture", "attack_paths_count", _safe_csv_cell(summary["attack_paths_count"])]
    )
    writer.writerow(
        ["posture", "drift_findings_total", _safe_csv_cell(summary["drift_findings_total"])]
    )
    for sev, count in sorted(summary["drift_by_severity"].items()):
        writer.writerow(["drift_severity", _safe_csv_cell(sev), _safe_csv_cell(count)])
    writer.writerow(
        [
            "compliance",
            "overall_readiness_pct",
            _safe_csv_cell(summary["compliance"]["overall_readiness_pct"]),
        ]
    )
    for fw in summary["compliance"]["frameworks"]:
        writer.writerow(
            [
                "compliance_framework",
                _safe_csv_cell(fw["framework"]),
                _safe_csv_cell(f"{fw['readiness_pct']}%"),
            ]
        )
    for tenant in summary["tenants"]:
        writer.writerow(
            ["tenant", _safe_csv_cell(tenant["slug"]), _safe_csv_cell(tenant["name"])]
        )
    writer.writerow(["approvals", "pending", _safe_csv_cell(summary["approvals"]["pending"])])
    writer.writerow(["approvals", "approved", _safe_csv_cell(summary["approvals"]["approved"])])
    return buf.getvalue()


def render_executive_pdf(summary: dict[str, Any]) -> bytes:
    """Generate a deterministic valid PDF 1.4 executive report without native libraries."""
    lines: list[tuple[str, int, str]] = [
        ("F2", 16, "AegisBrain MSP Executive Security Report"),
        ("F1", 10, f"Generated: {summary['generated_at']}  |  Scope: {summary['scope']}"),
        ("F1", 10, "-" * 80),
        ("F2", 12, "Posture Overview"),
        (
            "F1",
            10,
            f"Tenants: {summary['tenant_count']}  |  "
            f"Graph Nodes: {summary['graph_nodes_total']}  |  "
            f"Avg Risk Score: {summary['average_risk_score']}",
        ),
        (
            "F1",
            10,
            f"Drift Findings: {summary['drift_findings_total']}  |  "
            f"Attack Paths: {summary['attack_paths_count']}  |  "
            f"Pending Approvals: {summary['approvals']['pending']}",
        ),
        ("F2", 12, "Drift Findings by Severity"),
        (
            "F1",
            10,
            "  ".join(f"{k.upper()}: {v}" for k, v in sorted(summary["drift_by_severity"].items())),
        ),
        ("F2", 12, "Compliance Readiness"),
        ("F1", 10, f"Overall Readiness: {summary['compliance']['overall_readiness_pct']}%"),
    ]
    for fw in summary["compliance"]["frameworks"]:
        lines.append(
            (
                "F1",
                10,
                f"  - {fw['framework']}: {fw['readiness_pct']}% "
                f"({fw['controls_passing']}/{fw['controls_total']} passing)",
            )
        )
    if summary["top_attack_paths"]:
        lines.append(("F2", 12, "Top Attack Paths"))
        for ap in summary["top_attack_paths"]:
            lines.append(
                (
                    "F1",
                    9,
                    f"  - score={ap['composite_score']} hops={ap['hops']} "
                    f"entry={ap['entry_node_id']} -> target={ap['target_node_id']}",
                )
            )

    lines.append(("F1", 8, "-" * 96))
    lines.append(
        (
            "F1",
            8,
            "DISCLAIMER: AI-assisted security operations aid only; not legal, financial, or "
            "compliance certification advice.",
        )
    )
    lines.append(
        (
            "F1",
            8,
            "AI can make mistakes; validate independently before production action. "
            "Provided 'as is' (MIT License) with no liability.",
        )
    )

    content_ops = ["BT"]
    y = 750
    for font_key, size, text in lines:
        if y < 50:
            break
        content_ops.append(f"/{font_key} {size} Tf")
        content_ops.append(f"1 0 0 1 50 {y} Tm")
        content_ops.append(f"({_pdf_escape(text)}) Tj")
        y -= size + 7
    content_ops.append("ET")
    stream_data = "\n".join(content_ops).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        (
            f"6 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)
