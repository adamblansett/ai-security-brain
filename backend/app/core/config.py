"""Typed application configuration with fail-fast production validation."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnv = Literal["development", "test", "production"]
BrainMode = Literal["standalone", "orchestrator", "hybrid"]
LLMProvider = Literal["mock", "ollama", "gemini"]

_INSECURE_DEFAULTS = {
    "dev-only-change-me-32-bytes-minimum-secret",
    "dev-only-vault-master-key-change-in-production",
    "dev-only-webhook-secret-change-in-production",
    "changeme",
    "secret",
    "",
}


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "AegisBrain — AI IT Security Brain"
    app_version: str = "0.6.0"
    app_env: AppEnv = "development"
    brain_mode: BrainMode = "hybrid"
    collector_daemon_enabled: bool = False

    database_url: str = "sqlite+aiosqlite:///./security_brain.db"
    auth_secret_key: str = "dev-only-change-me-32-bytes-minimum-secret"
    auth_require_token: bool = False
    vault_master_key: str = "dev-only-vault-master-key-change-in-production"
    webhook_signing_secret: str = "dev-only-webhook-secret-change-in-production"
    enforce_separation_of_duties: bool = True
    cors_origins: str = "http://localhost:3000,http://localhost:5173"
    rate_limit_requests_per_minute: int = 180

    # Enterprise SSO (opt-in; disabled by default so existing HS256 JWT auth is untouched)
    sso_enabled: bool = False
    sso_default_role: str = "viewer"
    sso_group_role_map: str = (
        '{"aegis-platform-admins":"platform_admin","aegis-msp-admins":"msp_admin",'
        '"aegis-approvers":"sec_approver","aegis-analysts":"analyst","aegis-viewers":"viewer"}'
    )
    sso_oidc_issuer: str = ""
    sso_oidc_audience: str = "aegisbrain"
    sso_oidc_jwks_url: str = ""
    sso_oidc_jwks_json: str = ""
    sso_oidc_public_key_pem: str = ""
    sso_saml_idp_entity_id: str = ""
    sso_saml_sp_entity_id: str = "urn:aegisbrain:sp"
    sso_saml_idp_cert_pem: str = ""
    sso_saml_require_signature: bool = False
    sso_session_ttl_seconds: int = 3600

    # Tiered LLM Router
    llm_provider: LLMProvider = "mock"
    llm_allow_cloud: bool = False
    llm_redact_pii_for_cloud: bool = True
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:14b-instruct"
    gemini_api_key: str = ""

    # Mode A Unified Control-Plane Orchestrator adapter base URLs
    ai_soc_analyst_url: str = ""
    ai_it_admin_url: str = ""
    ai_compliance_auditor_url: str = ""
    ai_data_governance_url: str = ""
    code_audit_url: str = ""
    allow_local_orchestrator_urls: bool = True

    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


def validate_production_security(settings: Settings) -> None:
    """Fail fast in production when insecure defaults or wildcard CORS remain."""
    if settings.app_env != "production":
        return

    errors: list[str] = []
    if settings.auth_secret_key in _INSECURE_DEFAULTS or len(settings.auth_secret_key) < 32:
        errors.append("AUTH_SECRET_KEY must be set to a unique value >= 32 chars in production.")
    if settings.vault_master_key in _INSECURE_DEFAULTS or len(settings.vault_master_key) < 32:
        errors.append("VAULT_MASTER_KEY must be set to a unique value >= 32 chars in production.")
    if (
        settings.webhook_signing_secret in _INSECURE_DEFAULTS
        or len(settings.webhook_signing_secret) < 24
    ):
        errors.append(
            "WEBHOOK_SIGNING_SECRET must be set to a unique value >= 24 chars in production."
        )
    if "*" in settings.cors_origin_list():
        errors.append("CORS_ORIGINS must not contain wildcard '*' in production.")
    if not settings.auth_require_token:
        errors.append("AUTH_REQUIRE_TOKEN must be true in production.")

    if errors:
        raise RuntimeError("Production security validation failed: " + " ".join(errors))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
