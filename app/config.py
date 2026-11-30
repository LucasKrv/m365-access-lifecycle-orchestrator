"""Application configuration loaded from environment variables via Pydantic Settings."""

from functools import lru_cache
from zoneinfo import ZoneInfo

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings loaded from `.env` or environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = Field(default="m365-access-lifecycle-orchestrator")
    app_env: str = Field(default="development")
    log_level: str = Field(default="INFO")
    dry_run: bool = Field(default=True)
    timezone: str = Field(default="America/Sao_Paulo")
    default_block_time: str = Field(default="09:00")
    default_unblock_time: str = Field(default="18:00")
    immediate_execution_margin_minutes: int = Field(default=2, ge=0)
    database_url: str = Field(default="sqlite:///data/access_lifecycle.db")

    # MoviDesk Webhook & API
    movidesk_webhook_secret: str = Field(default="change-me-in-production")
    movidesk_api_base_url: str = Field(default="https://api.movidesk.com/public/v1")
    movidesk_api_token: str = Field(default="")
    movidesk_target_category: str = Field(default="GESTÃO DE ACESSO")
    movidesk_target_subcatalog: str = Field(default="BLOQUEIO DE ACESSO")
    movidesk_field_email: str = Field(default="E-mail corporativo")
    movidesk_field_start_date: str = Field(default="Data de Início do Período")
    movidesk_field_end_date: str = Field(default="Data de Fim do Período")

    # Microsoft Entra ID / Graph API (App-Only)
    azure_tenant_id: str = Field(default="")
    azure_client_id: str = Field(default="")
    azure_client_secret: str = Field(default="")

    # Security Guardrails
    protected_upns: str = Field(default="")

    # Microsoft Teams
    teams_webhook_url: str = Field(default="")

    @property
    def tzinfo(self) -> ZoneInfo:
        """Return ZoneInfo object for the configured timezone."""
        return ZoneInfo(self.timezone)

    @property
    def protected_upns_set(self) -> set[str]:
        """Return a normalized lowercase set of protected UPNs."""
        if not self.protected_upns.strip():
            return set()
        return {
            item.strip().lower()
            for item in self.protected_upns.split(",")
            if item.strip()
        }


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
