"""Native SARIF 2.1.0 and Cloud IAM/Exposure snapshot ingestion into the Knowledge Graph."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import GraphEdge, GraphNode
from app.governance.service import append_audit_event
from app.graph.service import capture_snapshot, upsert_edge, upsert_node

_SECRET_SCANNERS = frozenset(
    {
        "gitleaks",
        "trufflehog",
        "detect-secrets",
        "secret-scanning",
        "github-secret-scanning",
        "kingfisher",
    }
)
_SECRET_TAGS = frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "hardcoded-secret",
        "secret-scanning",
        "cwe-798",
        "external/cwe/cwe-798",
    }
)
_SECRET_RULE_ID_RE = re.compile(
    r"(secret|api[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?key|"
    r"credential|hardcoded[_-]?(secret|password|token)|cwe-798|gitleaks|trufflehog)",
    re.I,
)


def _normalize_repo_from_uri(uri: str) -> str:
    """Derive an owner-qualified repository identity from a SARIF repositoryUri."""
    raw = uri.strip()
    if not raw:
        return ""
    # Handle SCP-style Git URLs (e.g., git@github.com:acme/api.git)
    scp_match = re.match(r"^[^@/\s]+@[^:/\s]+:(.+)$", raw)
    if scp_match:
        path = scp_match.group(1).strip("/").removesuffix(".git")
        return path or raw
    parsed = urlparse(raw)
    if parsed.scheme and parsed.path:
        path = parsed.path.strip("/").removesuffix(".git")
        if path:
            return path
    return raw.strip("/").removesuffix(".git")


def _is_secret_finding(tool_name: str, rule_id: str, tags: list[str]) -> bool:
    """Classify secret-detection findings from scanner/rule/tag metadata (not free-form text)."""
    tool_l = tool_name.strip().lower()
    if tool_l in _SECRET_SCANNERS or "secret" in tool_l:
        return True
    if any(t.strip().lower() in _SECRET_TAGS for t in tags):
        return True
    return bool(_SECRET_RULE_ID_RE.search(rule_id))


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

        run_repo = resolved_repo
        if not run_repo:
            vcp = run.get("versionControlProvenance")
            if isinstance(vcp, list) and vcp and isinstance(vcp[0], dict):
                uri = str(vcp[0].get("repositoryUri") or "").strip()
                if uri:
                    run_repo = _normalize_repo_from_uri(uri)
        repo_label = run_repo or "workspace-repo"
        if not resolved_repo and run_repo:
            resolved_repo = run_repo

        rules_list: list[dict[str, Any]] = []
        rule_meta: dict[str, dict[str, Any]] = {}
        raw_rules = driver.get("rules")
        if isinstance(raw_rules, list):
            for rule in raw_rules:
                if isinstance(rule, dict):
                    rules_list.append(rule)
                    if rule.get("id"):
                        rule_meta[str(rule["id"])] = rule

        run_artifacts: list[dict[str, Any]] = []
        raw_artifacts = run.get("artifacts")
        if isinstance(raw_artifacts, list):
            run_artifacts = [a for a in raw_artifacts if isinstance(a, dict)]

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
            existing_target = (
                await db.execute(
                    select(GraphNode).where(
                        GraphNode.tenant_id == tenant_id,
                        GraphNode.external_key == full_target,
                    )
                )
            ).scalar_one_or_none()
            if existing_target is not None:
                target_node = existing_target
            else:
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

            rule_info: dict[str, Any] = {}
            raw_rule_id = result.get("ruleId")
            raw_rule_idx = result.get("ruleIndex")
            if raw_rule_idx is None and isinstance(result.get("rule"), dict):
                raw_rule_idx = result["rule"].get("index")
                if not raw_rule_id:
                    raw_rule_id = result["rule"].get("id")

            indexed_rule: dict[str, Any] | None = None
            if raw_rule_idx is not None:
                try:
                    idx_int = int(raw_rule_idx)
                    if 0 <= idx_int < len(rules_list):
                        indexed_rule = rules_list[idx_int]
                except (TypeError, ValueError):
                    indexed_rule = None

            if raw_rule_id:
                rule_id = str(raw_rule_id)
                rule_info = rule_meta.get(rule_id) or (indexed_rule or {})
            elif indexed_rule is not None:
                rule_info = indexed_rule
                rule_id = str(indexed_rule.get("id") or f"RULE-{res_idx}")
            else:
                rule_id = f"RULE-{res_idx}"

            rule_props = rule_info.get("properties")
            if not isinstance(rule_props, dict):
                rule_props = {}
            res_props = result.get("properties")
            if not isinstance(res_props, dict):
                res_props = {}

            artifact_uri = ""
            start_line = 0
            locations = result.get("locations")
            if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict):
                        artifact_uri = str(art.get("uri") or "").strip()
                        if not artifact_uri and art.get("index") is not None:
                            try:
                                art_idx = int(art["index"])
                                if 0 <= art_idx < len(run_artifacts):
                                    art_loc = run_artifacts[art_idx].get("location")
                                    if isinstance(art_loc, dict):
                                        artifact_uri = str(art_loc.get("uri") or "").strip()
                            except (TypeError, ValueError):
                                artifact_uri = ""
                    reg = phys.get("region")
                    if isinstance(reg, dict):
                        try:
                            start_line = int(reg.get("startLine", 0))
                        except (TypeError, ValueError):
                            start_line = 0

            tags_raw = rule_props.get("tags")
            tags = [str(t) for t in tags_raw] if isinstance(tags_raw, list) else []
            is_secret = _is_secret_finding(tool_name, rule_id, tags)
            node_kind = "secret" if is_secret else "vulnerability"

            level = str(result.get("level") or "warning")
            sec_sev = res_props.get("security-severity", rule_props.get("security-severity"))
            risk_score = _sarif_risk_score(level, sec_sev)
            if is_secret:
                risk_score = max(risk_score, 90.0)

            fingerprint_src = f"{tool_name}|{repo_label}|{rule_id}|{artifact_uri}|{start_line}"
            fp = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()[:12]
            ext_key = f"{tenant_slug}:sarif:{node_kind}:{rule_id[:36]}:{fp}"

            # Build labels strictly from rule/location metadata so raw matched secrets
            # in free-form SARIF messages are never persisted in plaintext graph labels.
            loc_part = (
                f"{artifact_uri}:{start_line}"
                if artifact_uri and start_line > 0
                else artifact_uri
            )
            label = (
                f"[{tool_name}] {rule_id} ({loc_part})"
                if loc_part
                else f"[{tool_name}] {rule_id}"
            )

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
    active_edge_ids: set[str] = set()
    nodes_upserted = 0
    edges_upserted = 0
    edges_removed = 0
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
                    edge = await upsert_edge(
                        db,
                        tenant_id=tenant_id,
                        source_id=rnode.id,
                        target_id=tid,
                        edge_kind="HAS_ACCESS",
                        weight=0.7 if is_admin else 1.0,
                        exploitability=0.9 if is_admin else 0.65,
                        evidence={"source": "cloud_iam_snapshot", "provider": provider},
                    )
                    active_edge_ids.add(edge.id)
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
                    edge = await upsert_edge(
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
                    active_edge_ids.add(edge.id)
                    edges_upserted += 1

    # Reconcile stale IAM edges previously owned by this tenant/provider/source so
    # revoked role assumptions and resource grants are removed from attack paths.
    existing_edges = (
        (await db.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id)))
        .scalars()
        .all()
    )
    for existing_edge in existing_edges:
        ev = existing_edge.evidence or {}
        if (
            ev.get("source") == "cloud_iam_snapshot"
            and ev.get("provider") == provider
            and existing_edge.id not in active_edge_ids
        ):
            await db.delete(existing_edge)
            edges_removed += 1
    if edges_removed:
        await db.flush()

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
            "edges_removed": edges_removed,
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
        "edges_removed": edges_removed,
        "public_resources": public_resources,
        "unmfa_identities": unmfa_identities,
        "snapshot_sha256": snap.sha256_digest,
    }
