"""Kubernetes admission webhook evaluation engine (OPA/Kyverno-aligned guardrails)."""

from app.admission.service import (
    ADMISSION_POLICIES,
    evaluate_admission_review,
    list_admission_policies,
)

__all__ = ["ADMISSION_POLICIES", "evaluate_admission_review", "list_admission_policies"]
