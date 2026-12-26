"""Native SARIF 2.1.0 and Cloud IAM/Exposure snapshot ingestion into the Knowledge Graph."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.governance.service import append_audit_event
from app.graph.service import capture_snapshot, upsert_edge, upsert_node

_SECRET_HINTS = re.compile(
    r"(secret|token|api[_-]?key|credential|password|private[_-]?key|gitleaks|trufflehog|aws_access)",
    re.I,
)


def _sarif_risk_score(level: str, security_severity: Any) -> float:
    """Convert SARIF level or CVSS-style security-severity into a 0-100 risk score."""
    if security_severity is not None:
        try:
            score = float(security_severity)
            if 0.0 <= score <= 10.0:
                return round(max(20.0, min(98.0, score * 10.0)), 1)
            return round(max(20.0, min(98.0, score)), 1)
        except (TypeError, ValueError):
            pass
    lvl = level.strip().lower()
    if lvl == "error":
        return 86.0
    if lvl == "warning":
        return 68.0
    return 44.0


async def ingest_sarif_report(
    db: AsyncSession,
    *,
    tenant_id: str,
    tenant_slug: str,
    sarif_payload: dict[str, Any],
    repo_name: str | None = None,
    target_external_key: str | None = None,
    actor_id: str = "sarif-ingest",
) -> dict[str, Any]:
    """Parse a SARIF 2.1.0 report (Trivy, Semgrep, CodeQL, Gitleaks, vibe-audit) into the graph."""
    runs = sarif_payload.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF payload must contain a non-empty 'runs' array.")

    tools_seen: list[str] = []
    findings_ingested = 0
    secrets_detected = 0
    vulnerabilities_detected = 0
    resolved_repo = (repo_name or "").strip()

    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {})
        if not isinstance(driver, dict):
            driver = {}
        tool_name = str(driver.get("name") or f"scanner-{run_idx}").strip()
        if tool_name not in tools_seen:
            tools_seen.append(tool_name)

        if not resolved_repo:
            vcp = run.get("versionControlProvenance")
            if isinstance(vcp, list) and vcp and isinstance(vcp[0], dict):
                uri = str(vcp[0].get("repositoryUri") or "").strip()
                if uri:
                    resolved_repo = uri.rstrip("/").split("/")[-1].removesuffix(".git")
        repo_label = resolved_repo or "workspace-repo"

        rule_meta: dict[str, dict[str, Any]] = {}
        raw_rules = driver.get("rules")
        if isinstance(raw_rules, list):
            for rule in raw_rules:
                if isinstance(rule, dict) and rule.get("id"):
                    rule_meta[str(rule["id"])] = rule

        repo_node = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:repo:{repo_label}",
            node_kind="repo",
            label=repo_label,
            risk_score=62.0,
            attributes={"source": "sarif_2.1.0", "scanner": tool_name},
        )

        target_node = None
        if target_external_key and target_external_key.strip():
            clean_target = target_external_key.strip()
            full_target = (
                clean_target
                if clean_target.startswith(f"{tenant_slug}:")
                else f"{tenant_slug}:{clean_target}"
            )
            target_node = await upsert_node(
                db,
                tenant_id=tenant_id,
                external_key=full_target,
                node_kind="asset",
                label=clean_target.split(":", 1)[-1],
                risk_score=74.0,
            )

        raw_results = run.get("results")
        if not isinstance(raw_results, list):
            continue

        for res_idx, result in enumerate(raw_results):
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or f"RULE-{res_idx}")
            rule_info = rule_meta.get(rule_id, {})
            rule_props = rule_info.get("properties")
            if not isinstance(rule_props, dict):
                rule_props = {}
            res_props = result.get("properties")
            if not isinstance(res_props, dict):
                res_props = {}

            msg_obj = result.get("message")
            msg_text = (
                str(msg_obj.get("text") or "")
                if isinstance(msg_obj, dict)
                else str(msg_obj or "")
            ).strip()
            short_desc = ""
            if isinstance(rule_info.get("shortDescription"), dict):
                short_desc = str(rule_info["shortDescription"].get("text") or "").strip()

            artifact_uri = ""
            start_line = 0
            locations = result.get("locations")
            if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict):
                        artifact_uri = str(art.get("uri") or "")
                    reg = phys.get("region")
                    if isinstance(reg, dict):
                        try:
                            start_line = int(reg.get("startLine", 0))
                        except (TypeError, ValueError):
                            start_line = 0

            tags_raw = rule_props.get("tags")
            tags = [str(t) for t in tags_raw] if isinstance(tags_raw, list) else []
            combined_text = f"{tool_name} {rule_id} {short_desc} {msg_text} {' '.join(tags)}"
            is_secret = bool(_SECRET_HINTS.search(combined_text))
            node_kind = "secret" if is_secret else "vulnerability"

            level = str(result.get("level") or "warning")
            sec_sev = res_props.get("security-severity", rule_props.get("security-severity"))
            risk_score = _sarif_risk_score(level, sec_sev)
            if is_secret:
                risk_score = max(risk_score, 90.0)

            fingerprint_src = f"{tool_name}|{repo_label}|{rule_id}|{artifact_uri}|{start_line}"
            fp = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()[:12]
            ext_key = f"{tenant_slug}:sarif:{node_kind}:{rule_id[:36]}:{fp}"
            label = f"[{tool_name}] {rule_id}: {(msg_text or short_desc or artifact_uri)[:120]}"

            finding_node = await upsert_node(
                db,
                tenant_id=tenant_id,
                external_key=ext_key,
                node_kind=node_kind,
                label=label[:200],
                risk_score=risk_score,
                internet_exposed=risk_score >= 80.0,
                attributes={
                    "source": "sarif_2.1.0",
                    "scanner": tool_name,
                    "rule_id": rule_id,
                    "level": level,
                    "artifact_uri": artifact_uri,
                    "start_line": start_line,
                    "tags": tags[:10],
                    "in_repo": is_secret,
                },
            )
            await upsert_edge(
                db,
                tenant_id=tenant_id,
                source_id=repo_node.id,
                target_id=finding_node.id,
                edge_kind="EXPOSES",
                weight=0.75 if is_secret else 0.85,
                exploitability=0.88 if is_secret else round(min(0.95, risk_score / 100.0), 2),
                evidence={
                    "source": "sarif_2.1.0",
                    "scanner": tool_name,
                    "rule_id": rule_id,
                    "artifact_uri": artifact_uri,
                    "start_line": start_line,
                },
            )
            if target_node is not None:
                await upsert_edge(
                    db,
                    tenant_id=tenant_id,
                    source_id=finding_node.id,
                    target_id=target_node.id,
                    edge_kind="EXPOSES",
                    weight=0.8,
                    exploitability=0.84,
                    evidence={"source": "sarif_2.1.0", "linked_target": target_node.external_key},
                )

            findings_ingested += 1
            if is_secret:
                secrets_detected += 1
            else:
                vulnerabilities_detected += 1

    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="ingest.sarif",
        actor_id=actor_id,
        payload={
            "repo": resolved_repo or "workspace-repo",
            "tools": tools_seen,
            "findings_ingested": findings_ingested,
            "secrets_detected": secrets_detected,
            "vulnerabilities_detected": vulnerabilities_detected,
            "snapshot_sha256": snap.sha256_digest,
        },
    )
    await db.commit()
    return {
        "source": "sarif_2.1.0",
        "repo": resolved_repo or "workspace-repo",
        "tools": tools_seen,
        "findings_ingested": findings_ingested,
        "secrets_detected": secrets_detected,
        "vulnerabilities_detected": vulnerabilities_detected,
        "snapshot_sha256": snap.sha256_digest,
    }


async def ingest_cloud_iam_snapshot(
    db: AsyncSession,
    *,
    tenant_id: str,
    tenant_slug: str,
    iam_payload: dict[str, Any],
    actor_id: str = "cloud-iam-ingest",
) -> dict[str, Any]:
    """Ingest AWS/GCP/Cloudflare IAM identities, roles, trust policies, and public resources."""
    provider = str(iam_payload.get("provider") or "aws").strip().lower()
    raw_identities = iam_payload.get("identities")
    raw_roles = iam_payload.get("roles")
    raw_resources = iam_payload.get("resources")

    identities: list[dict[str, Any]] = (
        [i for i in raw_identities if isinstance(i, dict)]
        if isinstance(raw_identities, list)
        else []
    )
    roles: list[dict[str, Any]] = (
        [r for r in raw_roles if isinstance(r, dict)] if isinstance(raw_roles, list) else []
    )
    resources: list[dict[str, Any]] = (
        [r for r in raw_resources if isinstance(r, dict)]
        if isinstance(raw_resources, list)
        else []
    )

    if not identities and not roles and not resources:
        raise ValueError(
            "Cloud IAM snapshot must include at least one of 'identities', 'roles', or 'resources'."
        )

    resource_nodes: dict[str, str] = {}
    role_nodes: dict[str, tuple[str, dict[str, Any]]] = {}
    nodes_upserted = 0
    edges_upserted = 0
    public_resources = 0
    unmfa_identities = 0

    for res in resources:
        rid = str(res.get("id") or "").strip()
        if not rid:
            continue
        is_public = bool(res.get("public_access", False))
        contains_pii = bool(res.get("contains_pii", False))
        crown_jewel = bool(res.get("crown_jewel", contains_pii))
        if is_public:
            public_resources += 1
        node_kind = "data_store" if (contains_pii and crown_jewel) else "cloud_resource"
        default_risk = 92.0 if (is_public and crown_jewel) else 84.0 if is_public else 55.0
        node = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:cloud:{provider}:res:{rid}",
            node_kind=node_kind,
            label=str(res.get("label") or rid)[:200],
            risk_score=float(res.get("risk_score", default_risk)),
            crown_jewel=crown_jewel,
            internet_exposed=is_public,
            attributes={
                "source": "cloud_iam_snapshot",
                "provider": provider,
                "resource_type": str(res.get("resource_type") or "storage"),
                "public_access": is_public,
                "contains_pii": contains_pii,
            },
        )
        resource_nodes[rid] = node.id
        nodes_upserted += 1

    for role in roles:
        role_id = str(role.get("id") or "").strip()
        if not role_id:
            continue
        is_admin = bool(role.get("admin", False))
        trust_all = bool(role.get("trust_all_principals", False))
        default_risk = 90.0 if (is_admin or trust_all) else 62.0
        rnode = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:cloud:{provider}:role:{role_id}",
            node_kind="role",
            label=str(role.get("label") or role_id)[:200],
            risk_score=float(role.get("risk_score", default_risk)),
            internet_exposed=trust_all,
            attributes={
                "source": "cloud_iam_snapshot",
                "provider": provider,
                "admin": is_admin,
                "trust_all_principals": trust_all,
            },
        )
        role_nodes[role_id] = (rnode.id, role)
        nodes_upserted += 1

        target_res_ids = role.get("resources")
        if isinstance(target_res_ids, list):
            for target_rid in target_res_ids:
                tid = resource_nodes.get(str(target_rid))
                if tid:
                    await upsert_edge(
                        db,
                        tenant_id=tenant_id,
                        source_id=rnode.id,
                        target_id=tid,
                        edge_kind="HAS_ACCESS",
                        weight=0.7 if is_admin else 1.0,
                        exploitability=0.9 if is_admin else 0.65,
                        evidence={"source": "cloud_iam_snapshot", "provider": provider},
                    )
                    edges_upserted += 1

    for ident in identities:
        iid = str(ident.get("id") or "").strip()
        if not iid:
            continue
        mfa_enabled = bool(ident.get("mfa_enabled", True))
        stale = bool(ident.get("stale_credential", False))
        privileged = bool(ident.get("privileged", False))
        if not mfa_enabled:
            unmfa_identities += 1
        if not mfa_enabled and privileged:
            default_risk = 88.0
        elif not mfa_enabled or stale:
            default_risk = 76.0
        else:
            default_risk = 40.0
        inode = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:cloud:{provider}:id:{iid}",
            node_kind="identity",
            label=str(ident.get("label") or iid)[:200],
            risk_score=float(ident.get("risk_score", default_risk)),
            internet_exposed=bool(ident.get("internet_exposed", not mfa_enabled)),
            attributes={
                "source": "cloud_iam_snapshot",
                "provider": provider,
                "mfa_enabled": mfa_enabled,
                "stale_credential": stale,
                "privileged": privileged,
            },
        )
        nodes_upserted += 1

        role_refs = ident.get("roles")
        if isinstance(role_refs, list):
            for role_ref in role_refs:
                entry = role_nodes.get(str(role_ref))
                if entry:
                    rnode_id, role_meta = entry
                    high_exp = (
                        not mfa_enabled
                        or stale
                        or bool(role_meta.get("trust_all_principals", False))
                        or bool(role_meta.get("admin", False))
                    )
                    await upsert_edge(
                        db,
                        tenant_id=tenant_id,
                        source_id=inode.id,
                        target_id=rnode_id,
                        edge_kind="CAN_ASSUME",
                        weight=0.75 if high_exp else 1.1,
                        exploitability=0.88 if high_exp else 0.55,
                        evidence={
                            "source": "cloud_iam_snapshot",
                            "provider": provider,
                            "mfa_enabled": mfa_enabled,
                        },
                    )
                    edges_upserted += 1

    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="ingest.cloud_iam",
        actor_id=actor_id,
        payload={
            "provider": provider,
            "nodes_upserted": nodes_upserted,
            "edges_upserted": edges_upserted,
            "public_resources": public_resources,
            "unmfa_identities": unmfa_identities,
            "snapshot_sha256": snap.sha256_digest,
        },
    )
    await db.commit()
    return {
        "source": "cloud_iam",
        "provider": provider,
        "nodes_upserted": nodes_upserted,
        "edges_upserted": edges_upserted,
        "public_resources": public_resources,
        "unmfa_identities": unmfa_identities,
        "snapshot_sha256": snap.sha256_digest,
    }
