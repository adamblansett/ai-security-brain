# @adamblansett/ai-security-brain-mcp

Zero-dependency stdio MCP server exposing 10 AegisBrain (`adamblansett/ai-security-brain`) tools: security graph queries, Dijkstra attack-path simulation, counterfactual What-If choke-point mitigation, SARIF 2.1.0 ingest & export, GitHub/AWS/Okta read-only pull collectors, 5-agent investigations, dry-run patch synthesis (`409` HITL gate), compliance blast-radius checks, and SHA-256 audit verification.

## Usage

```bash
npx -y @adamblansett/ai-security-brain-mcp
# or from a local checkout:
node bin/mcp.mjs
```

Set `AI_SECURITY_BRAIN_URL` (default `http://127.0.0.1:8000`) and optional `AI_SECURITY_BRAIN_TOKEN`.

