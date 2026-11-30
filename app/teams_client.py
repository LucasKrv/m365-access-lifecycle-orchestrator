"""Microsoft Teams notification client using Adaptive Cards (Workflows Webhook)."""

import logging
from typing import Literal

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)

SeverityLevel = Literal["info", "success", "warning", "high"]

_SEVERITY_COLOR_MAP: dict[SeverityLevel, str] = {
    "info": "Accent",
    "success": "Good",
    "warning": "Warning",
    "high": "Attention",
}


class TeamsClient:
    """Async client to post Adaptive Cards to a Microsoft Teams channel webhook."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._http_client = http_client

    @staticmethod
    def build_adaptive_card_payload(
        title: str,
        summary: str,
        facts: dict[str, str],
        severity: SeverityLevel = "info",
    ) -> dict:
        """Construct a Teams Workflows-compatible Adaptive Card v1.4 JSON payload."""
        color = _SEVERITY_COLOR_MAP.get(severity, "Accent")
        fact_items = [{"title": k, "value": v} for k, v in facts.items()]

        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "text": title,
                                "color": color,
                                "wrap": True,
                            },
                            {
                                "type": "TextBlock",
                                "text": summary,
                                "wrap": True,
                                "spacing": "Small",
                            },
                            {
                                "type": "FactSet",
                                "facts": fact_items,
                                "spacing": "Medium",
                            },
                        ],
                    },
                }
            ],
        }

    async def send_notification(
        self,
        title: str,
        summary: str,
        facts: dict[str, str],
        severity: SeverityLevel = "info",
    ) -> bool:
        """Send an Adaptive Card to the configured Microsoft Teams webhook URL."""
        payload = self.build_adaptive_card_payload(
            title=title,
            summary=summary,
            facts=facts,
            severity=severity,
        )

        if self._settings.dry_run:
            logger.info(
                "[DRY-RUN] Teams Adaptive Card [%s] '%s' | %s | facts=%s",
                severity.upper(),
                title,
                summary,
                facts,
            )
            return True

        if not self._settings.teams_webhook_url:
            logger.warning("TEAMS_WEBHOOK_URL is not configured; skipping Teams notification.")
            return False

        async def _post(client: httpx.AsyncClient) -> bool:
            resp = await client.post(
                self._settings.teams_webhook_url,
                json=payload,
                timeout=15.0,
            )
            resp.raise_for_status()
            return True

        if self._http_client is not None:
            return await _post(self._http_client)

        async with httpx.AsyncClient() as client:
            return await _post(client)
