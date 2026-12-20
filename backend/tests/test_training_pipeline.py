"""Tests for the zero-PII synthetic QLoRA dataset generator and verifier."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

_TRAINING_DIR = Path(__file__).resolve().parents[2] / "training"


def _load_module(name: str, filename: str) -> Any:
    if str(_TRAINING_DIR) not in sys.path:
        sys.path.insert(0, str(_TRAINING_DIR))
    spec = importlib.util.spec_from_file_location(name, _TRAINING_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_synthetic_generator_and_verifier() -> None:
    gen = _load_module("generate_synthetic_dataset", "generate_synthetic_dataset.py")
    samples = gen.generate_samples(12)
    assert len(samples) == 12
    for sample in samples:
        ok, errs = gen.verify_sample(sample)
        assert ok is True, errs

    # Reject hallucinated node_id or unsafe pattern
    bad = {
        **samples[0],
        "output": {**samples[0]["output"], "cited_node_ids": ["hallucinated-id"]},
    }
    ok_bad, errs_bad = gen.verify_sample(bad)
    assert ok_bad is False
    assert any("grounding" in e for e in errs_bad)

    bench = _load_module("eval_benchmark", "eval_benchmark.py")
    report = bench.run_benchmark(12)
    assert report["schema_and_grounding_pass_pct"] == 100.0
    assert report["failures"] == []
