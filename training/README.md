# Synthetic-Data, Verifier, QLoRA & Benchmark Pipeline

Generates verified, zero-PII synthetic multi-edition scenarios (`enterprise_vpc`, `msp_vciso`, `startup_saas`) across all four patch synthesizers (`terraform_hcl`, `scim_bulk`, `github_pr`, `waf_rule`) and runs deterministic schema, grounding, and safety benchmarks.

```bash
python training/generate_synthetic_dataset.py --count 24 --out training/output/security_brain_sft.jsonl
python training/eval_benchmark.py --count 24
```

See [qlora_config.yaml](qlora_config.yaml) for 4-bit NF4 QLoRA presets targeting 16 GB (`Qwen2.5-7B-Instruct`) and 24 GB (`Qwen2.5-14B-Instruct`) local GPUs.
