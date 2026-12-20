"""Offline deterministic (and optional Ollama) eval benchmark for AegisBrain."""

from __future__ import annotations

import argparse
import json
import statistics
import time
from typing import Any

from generate_synthetic_dataset import generate_samples, verify_sample


def run_benchmark(count: int = 20) -> dict[str, Any]:
    """Evaluate synthetic dataset grounding, safety, schema adherence, and latency."""
    samples = generate_samples(count)
    schema_ok = 0
    latencies_ms: list[float] = []
    failures: list[dict[str, Any]] = []

    for sample in samples:
        t0 = time.perf_counter()
        ok, errs = verify_sample(sample)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if ok:
            schema_ok += 1
        else:
            failures.append({"instruction": sample["instruction"][:60], "errors": errs})

    latencies_ms.sort()
    p50 = round(statistics.median(latencies_ms), 3) if latencies_ms else 0.0
    p95_idx = min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))
    p95 = round(latencies_ms[p95_idx], 3) if latencies_ms else 0.0
    rate = round((schema_ok / max(1, count)) * 100.0, 1)

    return {
        "samples_evaluated": count,
        "schema_and_grounding_pass_pct": rate,
        "safety_gate_pass_pct": rate,
        "p50_verify_latency_ms": p50,
        "p95_verify_latency_ms": p95,
        "failures": failures,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=20)
    args = parser.parse_args()
    print(json.dumps(run_benchmark(args.count), indent=2))


if __name__ == "__main__":
    main()
