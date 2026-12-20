# Synthetic-Data & QLoRA Fine-Tuning Scaffold

Generates deterministic, zero-PII synthetic multi-hop attack-path scenarios and grounded remediation pairs ready for QLoRA fine-tuning of 7B–14B self-hosted security specialist adapters (targeting single 16–24 GB VRAM GPUs via Ollama/vLLM).

```bash
python generate_synthetic_dataset.py --count 25 --out ./output/security_brain_sft.jsonl
```
