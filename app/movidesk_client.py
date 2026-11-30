"""MoviDesk REST API client for posting internal audit notes on tickets."""

import logging

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


class MoviDeskClient:
    """Async client for MoviDesk ticket updates (`PATCH /public/v1/tickets`)."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._http_client = http_client

    async def add_internal_note(self, ticket_id: int, note: str) -> bool:
        """
        Append an internal audit note to a MoviDesk ticket.

        In MoviDesk API, `type: 1` denotes an internal action (visible only to agents).
        """
        if self._settings.dry_run:
            logger.info("[DRY-RUN] MoviDesk internal note for ticket #%s: %s", ticket_id, note)
            return True

        if not self._settings.movidesk_api_token:
            logger.warning(
                "MOVIDESK_API_TOKEN is not configured; skipping internal note for ticket #%s.",
                ticket_id,
            )
            return False

        url = f"{self._settings.movidesk_api_base_url.rstrip('/')}/tickets"
        params = {
            "token": self._settings.movidesk_api_token,
            "id": str(ticket_id),
        }
        payload = {
            "actions": [
                {
                    "type": 1,  # 1 = Internal note in MoviDesk
                    "description": note,
                }
            ]
        }

        async def _send(client: httpx.AsyncClient) -> bool:
            resp = await client.patch(url, params=params, json=payload, timeout=15.0)
            resp.raise_for_status()
            return True

        if self._http_client is not None:
            return await _send(self._http_client)

        async with httpx.AsyncClient() as client:
            return await _send(client)
