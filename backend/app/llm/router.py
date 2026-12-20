"""Tiered LLM router: deterministic mock -> local Ollama/vLLM -> redacted cloud fallback."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.core.config import Settings
from app.llm.pii import redact_pii_and_secrets


@dataclass(frozen=True)
class LLMResult:
    provider_used: str
    content: str
    egress_redactions: int
    zero_egress_enforced: bool


class TieredLLMRouter:
    """Routes reasoning requests while respecting tenant and global zero-egress locks."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def generate(
        self,
        prompt: str,
        *,
        tenant_egress_policy: str = "zero_egress",
        mock_response: str = "",
    ) -> LLMResult:
        allow_cloud = self.settings.llm_allow_cloud and tenant_egress_policy != "zero_egress"
        provider = self.settings.llm_provider

        if provider == "mock":
            return LLMResult(
                provider_used="mock",
                content=mock_response or "Deterministic mock synthesis complete.",
                egress_redactions=0,
                zero_egress_enforced=True,
            )

        if provider == "ollama":
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post(
                        f"{self.settings.ollama_base_url.rstrip('/')}/api/generate",
                        json={
                            "model": self.settings.ollama_model,
                            "prompt": prompt,
                            "stream": False,
                        },
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    return LLMResult(
                        provider_used="ollama",
                        content=str(data.get("response", mock_response)),
                        egress_redactions=0,
                        zero_egress_enforced=True,
                    )
            except Exception:
                return LLMResult(
                    provider_used="mock-fallback",
                    content=mock_response or "Ollama unreachable; returned deterministic fallback.",
                    egress_redactions=0,
                    zero_egress_enforced=True,
                )

        # Cloud fallback (Gemini)
        if not allow_cloud or not self.settings.gemini_api_key:
            return LLMResult(
                provider_used="mock-egress-blocked",
                content=mock_response
                or "Cloud LLM egress blocked by zero_egress policy or missing API key.",
                egress_redactions=0,
                zero_egress_enforced=True,
            )

        redacted_prompt, redactions = (
            redact_pii_and_secrets(prompt)
            if self.settings.llm_redact_pii_for_cloud
            else (prompt, 0)
        )
        # Keep deterministic fallback if remote call fails in constrained environments
        try:
            url = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"gemini-2.5-flash:generateContent?key={self.settings.gemini_api_key}"
            )
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    url,
                    json={"contents": [{"parts": [{"text": redacted_prompt}]}]},
                )
                resp.raise_for_status()
                body = resp.json()
                text = (
                    body.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", mock_response)
                )
                return LLMResult(
                    provider_used="gemini-redacted",
                    content=str(text),
                    egress_redactions=redactions,
                    zero_egress_enforced=False,
                )
        except Exception:
            return LLMResult(
                provider_used="mock-fallback",
                content=mock_response,
                egress_redactions=redactions,
                zero_egress_enforced=True,
            )
