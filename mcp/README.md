# @adamblansett/ai-security-brain-mcp

Zero-dependency stdio MCP server exposing 12 AegisBrain (`adamblansett/ai-security-brain`) tools: security graph queries, Dijkstra attack-path simulation, counterfactual What-If choke-point mitigation, SARIF 2.1.0 ingest & export, Splunk HEC / Elastic ECS / Microsoft Sentinel SIEM alert ingest, GitHub/AWS/Okta/GCP/Azure read-only pull collectors, Enterprise OIDC/SAML SSO config discovery, 5-agent investigations, dry-run patch synthesis (`409` HITL gate), compliance blast-radius checks, and SHA-256 audit verification.

## Usage

```bash
npx -y @adamblansett/ai-security-brain-mcp
# or from a local checkout:
node bin/mcp.mjs
```

Set `AI_SECURITY_BRAIN_URL` (default `http://127.0.0.1:8000`) and optional `AI_SECURITY_BRAIN_TOKEN`.

