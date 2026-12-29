"""Deterministic Kubernetes AdmissionReview v1 evaluator (K8S-001..K8S-006)."""

from __future__ import annotations

from typing import Any

ADMISSION_POLICIES: list[dict[str, str]] = [
    {
        "id": "K8S-001",
        "severity": "critical",
        "title": "Disallow privileged containers",
        "control": "SOC2:CC6.6",
    },
    {
        "id": "K8S-002",
        "severity": "high",
        "title": "Require runAsNonRoot=true and non-zero UID",
        "control": "SOC2:CC6.1",
    },
    {
        "id": "K8S-003",
        "severity": "high",
        "title": "Disallow hostNetwork, hostPID, and hostIPC",
        "control": "NIST:PR.AA-05",
    },
    {
        "id": "K8S-004",
        "severity": "medium",
        "title": "Disallow mutable :latest or untagged container images",
        "control": "SOC2:CC7.1",
    },
    {
        "id": "K8S-005",
        "severity": "high",
        "title": "Require readOnlyRootFilesystem=true and capabilities.drop=['ALL']",
        "control": "NIST:PR.DS-01",
    },
    {
        "id": "K8S-006",
        "severity": "critical",
        "title": "Disallow wildcard cluster-admin RBAC bindings",
        "control": "SOC2:CC6.3",
    },
]


def list_admission_policies() -> dict[str, Any]:
    """Return the admission guardrail catalog plus OPA/Kyverno bundle references."""
    return {
        "policy_count": len(ADMISSION_POLICIES),
        "policies": list(ADMISSION_POLICIES),
        "bundles": {
            "opa_rego": "deploy/policies/opa/aegisbrain_admission.rego",
            "kyverno_yaml": "deploy/policies/kyverno/aegisbrain-guardrails.yaml",
            "helm_template": "deploy/helm/ai-security-brain/templates/admission-webhook.yaml",
        },
    }


def _extract_pod_spec(kind: str, obj: dict[str, Any]) -> dict[str, Any] | None:
    if kind == "Pod":
        spec = obj.get("spec")
        return spec if isinstance(spec, dict) else None
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}:
        template = (obj.get("spec") or {}).get("template") or {}
        spec = template.get("spec")
        return spec if isinstance(spec, dict) else None
    if kind == "CronJob":
        job_spec = ((obj.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}
        spec = (job_spec.get("template") or {}).get("spec")
        return spec if isinstance(spec, dict) else None
    return None


def _evaluate_pod_spec(pod_spec: dict[str, Any]) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if pod_spec.get("hostNetwork") or pod_spec.get("hostPID") or pod_spec.get("hostIPC"):
        violations.append(
            {
                "policy_id": "K8S-003",
                "severity": "high",
                "message": "Pod spec enables hostNetwork, hostPID, or hostIPC.",
            }
        )

    pod_sec = pod_spec.get("securityContext") or {}
    pod_non_root = pod_sec.get("runAsNonRoot") is True
    pod_uid = pod_sec.get("runAsUser")

    containers: list[dict[str, Any]] = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        raw = pod_spec.get(key)
        if isinstance(raw, list):
            containers.extend(c for c in raw if isinstance(c, dict))

    for c in containers:
        cname = str(c.get("name") or "container")
        sc = c.get("securityContext") or {}

        if sc.get("privileged") is True:
            violations.append(
                {
                    "policy_id": "K8S-001",
                    "severity": "critical",
                    "message": f"Container '{cname}' sets securityContext.privileged=true.",
                }
            )

        non_root = sc.get("runAsNonRoot") is True or (
            sc.get("runAsNonRoot") is None and pod_non_root
        )
        effective_uid = sc.get("runAsUser", pod_uid)
        if not non_root or effective_uid == 0:
            violations.append(
                {
                    "policy_id": "K8S-002",
                    "severity": "high",
                    "message": (
                        f"Container '{cname}' must enforce runAsNonRoot=true with non-zero UID."
                    ),
                }
            )

        image = str(c.get("image") or "").strip()
        if image and "@sha256:" not in image:
            tag_part = image.rsplit("/", 1)[-1]
            if ":" not in tag_part or tag_part.endswith(":latest"):
                violations.append(
                    {
                        "policy_id": "K8S-004",
                        "severity": "medium",
                        "message": f"Container '{cname}' uses untagged or :latest image '{image}'.",
                    }
                )

        drop_caps = [str(x).upper() for x in ((sc.get("capabilities") or {}).get("drop") or [])]
        if sc.get("readOnlyRootFilesystem") is not True or "ALL" not in drop_caps:
            violations.append(
                {
                    "policy_id": "K8S-005",
                    "severity": "high",
                    "message": (
                        f"Container '{cname}' must set readOnlyRootFilesystem=true "
                        "and capabilities.drop=['ALL']."
                    ),
                }
            )

    return violations


def _evaluate_rbac(kind: str, obj: dict[str, Any]) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    if kind in {"ClusterRole", "Role"}:
        for rule in obj.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            verbs = rule.get("verbs") or []
            resources = rule.get("resources") or []
            if "*" in verbs and "*" in resources:
                violations.append(
                    {
                        "policy_id": "K8S-006",
                        "severity": "critical",
                        "message": f"{kind} grants wildcard '*' verbs on '*' resources.",
                    }
                )
    elif kind == "ClusterRoleBinding":
        role_ref = obj.get("roleRef") or {}
        if role_ref.get("name") == "cluster-admin":
            subjects = obj.get("subjects") or []
            for subj in subjects:
                if isinstance(subj, dict) and str(subj.get("name") or "") in {
                    "system:unauthenticated",
                    "system:authenticated",
                    "default",
                }:
                    violations.append(
                        {
                            "policy_id": "K8S-006",
                            "severity": "critical",
                            "message": (
                                f"ClusterRoleBinding assigns cluster-admin to broad subject "
                                f"'{subj.get('name')}'."
                            ),
                        }
                    )
    return violations


def evaluate_admission_review(
    review: dict[str, Any],
    *,
    mode: str = "enforce",
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Evaluate a Kubernetes `admission.k8s.io/v1` AdmissionReview payload."""
    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"enforce", "audit"}:
        normalized_mode = "enforce"

    req = review.get("request") or {}
    uid = str(req.get("uid") or "")
    kind_obj = req.get("kind") or {}
    kind = str(kind_obj.get("kind") or "")
    obj = req.get("object") or {}

    violations: list[dict[str, str]] = []
    if isinstance(obj, dict):
        pod_spec = _extract_pod_spec(kind, obj)
        if pod_spec is not None:
            violations.extend(_evaluate_pod_spec(pod_spec))
        violations.extend(_evaluate_rbac(kind, obj))

    allowed = True if normalized_mode == "audit" else len(violations) == 0
    warnings = [f"[{v['policy_id']}] {v['message']}" for v in violations]

    response: dict[str, Any] = {
        "uid": uid,
        "allowed": allowed,
    }
    if warnings:
        response["warnings"] = warnings
    if not allowed:
        response["status"] = {
            "code": 403,
            "message": f"Denied by AegisBrain admission guardrails: {'; '.join(warnings)}",
        }

    return (
        {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": response,
        },
        violations,
    )
